"""
Tab 7 of LAPO SettingsDialog: TeamHub (Phase C1 — Observer Hub, Auto-TLS ECDSA P-256 Pinning,
Single-Use Invite Codes, Live Presence, Immediate Revocation, and Secure Client Pairing).

Security invariants:
- Phase C1 remote invites are strictly Observer-only (zero Remote Write).
- Legacy single-token mode is automatically disabled while Team Host Mode is enabled.
- Client pairing verifies peer TLS DER SHA-256 pin BEFORE transmitting any pairing token,
  and stores the issued `device_token` exclusively in LAPO's encrypted CredentialStore.
- Never writes tokens or invite pairing secrets into workspace files or project_settings.json.
"""

from __future__ import annotations

import socket
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Callable, Dict, List, Optional

from lapo.config import McpConfig
from lapo.mcp.firewall_helper import detect_local_lan_ip
from lapo.mcp.manager import McpServerManager, resolve_effective_bind_host
from lapo.team.client_helper import PairedTeamHostInfo, list_paired_team_hosts
from lapo.team.leases import CollaborationLeaseManager
from lapo.team.models import (
    LLM_EGRESS_LOCAL_ONLY,
    SUPPORTED_LLM_EGRESS_POLICIES,
    TeamConfig,
    decode_invite_code,
)
from lapo.team.promotion import PromotionService
from lapo.team.registry import TeamHubManager, pair_with_team_host
from lapo.team.sessions import SessionManager
from lapo.team.tls import (
    ensure_auto_tls_certificate,
    validate_team_transport_security,
)
from lapo.ui.treeview_helpers import (
    TreeviewEnhancer,
    attach_tree_scrollbars,
    bind_smart_canvas_scroll,
)


class TeamHubTab:
    """Manages Phase C1 TeamHub Host & Client Pairing UI inside SettingsDialog."""

    def __init__(
        self,
        dialog: tk.Misc,
        initial_state: Dict[str, Any],
        *,
        workspace_dir: Optional[Path] = None,
        mcp_manager: Optional[McpServerManager] = None,
        get_current_mcp_config: Optional[Callable[[], McpConfig]] = None,
        running_mode: bool = False,
        theme_manager: Any = None,
        team_helper_host: Any = None,
    ) -> None:
        self.dialog = dialog
        self.workspace_dir = workspace_dir
        self.mcp_manager = mcp_manager
        self._get_current_mcp_config = get_current_mcp_config
        self.running_mode = bool(running_mode)
        self.theme = theme_manager
        self._team_helper_host = team_helper_host

        raw_mcp = initial_state.get("mcp")
        mcp = raw_mcp if isinstance(raw_mcp, McpConfig) else McpConfig.from_dict(raw_mcp if isinstance(raw_mcp, dict) else None)

        self.var_team_host = tk.BooleanVar(value=bool(getattr(mcp, "team_host_mode", False)))
        self.var_auto_tls = tk.BooleanVar(value=bool(getattr(mcp, "auto_tls", True)))
        self.var_behind_proxy = tk.BooleanVar(value=bool(getattr(mcp, "behind_tls_proxy", False)))
        self.var_egress_policy = tk.StringVar(value=str(getattr(mcp, "team_llm_egress_policy", LLM_EGRESS_LOCAL_ONLY)))
        self.var_invite_ttl = tk.StringVar(value=str(getattr(mcp, "team_invite_ttl_seconds", 900)))
        self.var_pull_mirror = tk.BooleanVar(value=bool(getattr(mcp, "team_pull_mirror_enabled", False)))

        self.var_cert_fp = tk.StringVar(value="(Not generated yet — click Generate / Inspect Cert)")
        self.var_cert_meta = tk.StringVar(value="")

        # Invite creation controls
        self.var_inv_name = tk.StringVar(value="")
        self.var_inv_host = tk.StringVar(value=detect_local_lan_ip() or "127.0.0.1")
        self.var_inv_ws = tk.StringVar(value="")
        self.var_inv_egress = tk.StringVar(value=self.var_egress_policy.get())
        self.var_inv_ttl = tk.StringVar(value=self.var_invite_ttl.get())
        self.var_last_invite_uri = tk.StringVar(value="")
        self.var_invite_status = tk.StringVar(value="Phase C1 remote invites are Observer-only (zero Remote Write).")

        # Client pairing controls
        self.var_join_uri = tk.StringVar(value="")
        self.var_join_device = tk.StringVar(value=f"{socket.gethostname()}-LAPO")
        self.var_join_display = tk.StringVar(value="")
        self.var_join_status = tk.StringVar(value="Paste a lapo-invite://v1?... code from your Team Host to pair securely.")

        # Client AI Helper controls ("Assist Connected Team Host")
        local_llm = (
            self._team_helper_host.get_active_local_llm_settings()
            if (self._team_helper_host is not None and hasattr(self._team_helper_host, "get_active_local_llm_settings"))
            else {}
        )
        self._paired_hosts_by_label: Dict[str, PairedTeamHostInfo] = {}
        self.var_helper_host = tk.StringVar(value="")
        self.var_helper_ws = tk.StringVar(value="")
        self.var_helper_api_url = tk.StringVar(value=str(local_llm.get("api_base_url") or "http://127.0.0.1:47831/v1"))
        self.var_helper_model = tk.StringVar(value=str(local_llm.get("model_name") or ""))
        self.var_helper_status = tk.StringVar(
            value="Pair with a TeamHost above, then click 'Start Assisting Host' to contribute your local AI reviews."
        )
        self.combo_helper_host: Optional[ttk.Combobox] = None
        self.btn_helper_start: Optional[ttk.Button] = None
        self.btn_helper_stop: Optional[ttk.Button] = None

        # Live summary
        self.var_counts = tk.StringVar(value="Members: 0 | Connected: 0 | Idle: 0 | Active Invites: 0")

        self._team_manager = TeamHubManager(
            config=TeamConfig(
                team_host_mode=self.var_team_host.get(),
                auto_tls=self.var_auto_tls.get(),
                behind_tls_proxy=self.var_behind_proxy.get(),
                default_llm_egress_policy=self.var_egress_policy.get(),
                invite_ttl_seconds=int(self.var_invite_ttl.get() or 900),
            )
        )
        self._device_tree: Optional[ttk.Treeview] = None
        self._invite_tree: Optional[ttk.Treeview] = None
        self._session_tree: Optional[ttk.Treeview] = None
        self._promo_tree: Optional[ttk.Treeview] = None
        self._current_cert_sha256: str = ""
        self.var_c2_status = tk.StringVar(value="Isolated Sessions & 11-Step Promotion ready.")

        c2_base = Path(self._team_manager.team_dir)
        self._session_manager = SessionManager(c2_base / "sessions")
        self._lease_manager = CollaborationLeaseManager(c2_base / "leases")
        self._promotion_service = PromotionService(
            c2_base / "promotions",
            session_manager=self._session_manager,
            lease_manager=self._lease_manager,
        )

    # ------------------------------------------------------------------
    # Build UI
    # ------------------------------------------------------------------
    def build(self, parent: ttk.Frame) -> None:
        canvas = tk.Canvas(parent, highlightthickness=0, borderwidth=0)
        if self.theme is not None:
            try:
                canvas.configure(bg=self.theme.current.get("panel_bg", "#141d26"))
            except Exception:
                pass
        vbar = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vbar.set)
        vbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        content = ttk.Frame(canvas, style="Panel.TFrame", padding=(2, 2, 8, 6))
        win_id = canvas.create_window((0, 0), window=content, anchor="nw")
        content.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win_id, width=max(200, int(e.width) - 2)))
        self._refresh_scroll = bind_smart_canvas_scroll(canvas, content, extra_roots=(vbar,))

        # 1. Host Mode & Transport Security (Auto-TLS / Behind TLS Proxy)
        f_host = ttk.LabelFrame(
            content,
            text=" 1. TeamHub Host Mode & Transport Security (Phase C1 — Observer Hub) ",
            padding=8,
        )
        f_host.pack(fill="x", pady=(0, 8))

        r0 = ttk.Frame(f_host, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 4))
        ttk.Checkbutton(
            r0,
            text="Enable TeamHub Host Mode (disables legacy single-token; requires TLS or loopback proxy)",
            variable=self.var_team_host,
            command=self._refresh_transport_controls,
        ).pack(side="left")

        r1 = ttk.Frame(f_host, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 4))
        self.chk_auto_tls = ttk.Checkbutton(
            r1,
            text="Auto-TLS 1.3 (ECDSA P-256 + SHA-256 Pinning)",
            variable=self.var_auto_tls,
            command=self._on_auto_tls_toggled,
        )
        self.chk_auto_tls.pack(side="left", padx=(0, 14))
        self.chk_behind_proxy = ttk.Checkbutton(
            r1,
            text="Behind TLS Reverse Proxy (strictly loopback 127.0.0.1 + Allowed Peer IPs)",
            variable=self.var_behind_proxy,
            command=self._on_behind_proxy_toggled,
        )
        self.chk_behind_proxy.pack(side="left")

        r1b = ttk.Frame(f_host, style="Panel.TFrame")
        r1b.pack(fill="x", pady=(0, 4))
        ttk.Checkbutton(
            r1b,
            text="Enable Optional One-Way Read-Only Pull Mirror (Host -> Client convenience mirror; never writable)",
            variable=self.var_pull_mirror,
        ).pack(side="left")

        r2 = ttk.Frame(f_host, style="Panel.TFrame")
        r2.pack(fill="x", pady=(0, 4))
        ttk.Label(r2, text="Default LLM Egress Policy:").pack(side="left")
        ttk.Combobox(
            r2,
            textvariable=self.var_egress_policy,
            values=SUPPORTED_LLM_EGRESS_POLICIES,
            state="readonly",
            width=14,
        ).pack(side="left", padx=(6, 14))
        ttk.Label(r2, text="Default Invite TTL (sec):").pack(side="left")
        ttk.Entry(r2, textvariable=self.var_invite_ttl, width=8).pack(side="left", padx=(6, 12))
        ttk.Label(
            r2,
            text="(local_only = loopback only; lan_private = RFC1918/VPN; any = cloud opt-in)",
            style="Muted.TLabel",
        ).pack(side="left")

        # TLS Fingerprint Row
        r3 = ttk.Frame(f_host, style="Panel.TFrame")
        r3.pack(fill="x", pady=(4, 2))
        ttk.Label(r3, text="TLS Cert SHA-256 Pin:").pack(side="left")
        ent_fp = ttk.Entry(r3, textvariable=self.var_cert_fp, state="readonly")
        ent_fp.pack(side="left", fill="x", expand=True, padx=(6, 6))
        ttk.Button(r3, text="Copy Pin", command=self._copy_cert_pin).pack(side="left", padx=(0, 4))
        ttk.Button(r3, text="Ensure Cert", command=self._ensure_cert).pack(side="left", padx=(0, 4))
        ttk.Button(r3, text="Rotate Cert", command=self._rotate_cert).pack(side="left")
        ttk.Label(f_host, textvariable=self.var_cert_meta, style="Muted.TLabel").pack(anchor="w")

        # 2. Generate Single-Use Invite Code
        f_inv = ttk.LabelFrame(
            content,
            text=" 2. Single-Use Team Invite Generator (Observer Mode — Zero Remote Write) ",
            padding=8,
        )
        f_inv.pack(fill="x", pady=(0, 8))

        i0 = ttk.Frame(f_inv, style="Panel.TFrame")
        i0.pack(fill="x", pady=(0, 4))
        ttk.Label(i0, text="Member Name:", width=14).pack(side="left")
        ttk.Entry(i0, textvariable=self.var_inv_name, width=18).pack(side="left", padx=(0, 10))
        ttk.Label(i0, text="Connect Host/IP:").pack(side="left")
        ttk.Entry(i0, textvariable=self.var_inv_host, width=22).pack(side="left", padx=(4, 10))
        ttk.Label(i0, text="TTL (s):").pack(side="left")
        ttk.Entry(i0, textvariable=self.var_inv_ttl, width=7).pack(side="left", padx=(4, 0))

        i1 = ttk.Frame(f_inv, style="Panel.TFrame")
        i1.pack(fill="x", pady=(0, 4))
        ttk.Label(i1, text="Workspaces:", width=14).pack(side="left")
        ttk.Entry(i1, textvariable=self.var_inv_ws, width=26).pack(side="left", padx=(0, 10))
        ttk.Label(i1, text="LLM Egress:").pack(side="left")
        ttk.Combobox(
            i1,
            textvariable=self.var_inv_egress,
            values=SUPPORTED_LLM_EGRESS_POLICIES,
            state="readonly",
            width=13,
        ).pack(side="left", padx=(4, 10))
        ttk.Button(
            i1,
            text="+ Generate Single-Use Invite",
            style="Accent.TButton",
            command=self._generate_invite,
        ).pack(side="right")

        i2 = ttk.Frame(f_inv, style="Panel.TFrame")
        i2.pack(fill="x", pady=(2, 2))
        ttk.Label(i2, text="Invite Code:", width=14).pack(side="left")
        ttk.Entry(i2, textvariable=self.var_last_invite_uri, state="readonly").pack(
            side="left", fill="x", expand=True, padx=(0, 6)
        )
        ttk.Button(i2, text="Copy Invite", command=self._copy_invite_uri).pack(side="left")
        ttk.Label(f_inv, textvariable=self.var_invite_status, style="Muted.TLabel").pack(anchor="w")

        # 3. Members, Devices & Live Presence Table
        f_pres = ttk.LabelFrame(
            content,
            text=" 3. Paired Devices, Live Presence & Immediate Revocation ",
            padding=8,
        )
        f_pres.pack(fill="x", pady=(0, 8))

        p_top = ttk.Frame(f_pres, style="Panel.TFrame")
        p_top.pack(fill="x", pady=(0, 4))
        ttk.Label(p_top, textvariable=self.var_counts, style="Muted.TLabel").pack(side="left")
        ttk.Button(p_top, text="Clear Inactive", command=self._purge_inactive_records).pack(side="right", padx=(4, 0))
        ttk.Button(p_top, text="Delete Device", command=self._delete_selected_device).pack(side="right", padx=(4, 0))
        ttk.Button(p_top, text="Revoke Member", command=self._revoke_selected_member).pack(side="right", padx=(4, 0))
        ttk.Button(p_top, text="Revoke Device", command=self._revoke_selected_device).pack(side="right", padx=(4, 0))
        ttk.Button(p_top, text="Refresh", command=self.refresh_state).pack(side="right")

        cols = ("device_id", "member", "device_name", "role", "presence", "workspace", "egress", "last_seen")
        tree_wrap = ttk.Frame(f_pres, style="Panel.TFrame")
        tree_wrap.pack(fill="x", expand=True)
        self._device_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=5)
        for cid, title, w in (
            ("device_id", "Device ID", 108),
            ("member", "Member", 110),
            ("device_name", "Device Name", 120),
            ("role", "Role", 72),
            ("presence", "Presence", 84),
            ("workspace", "Workspace", 92),
            ("egress", "LLM Egress", 82),
            ("last_seen", "Last Seen (UTC)", 135),
        ):
            self._device_tree.heading(cid, text=title)
            self._device_tree.column(cid, width=w, minwidth=60, stretch=(cid in ("member", "device_name")))
        attach_tree_scrollbars(tree_wrap, self._device_tree)
        self._device_tree_enhancer = TreeviewEnhancer(self._device_tree, theme_manager=self.theme)

        # Active/Recent Invites mini-table
        inv_bar = ttk.Frame(f_pres, style="Panel.TFrame")
        inv_bar.pack(fill="x", pady=(6, 2))
        ttk.Label(inv_bar, text="Recent Invites:", style="Muted.TLabel").pack(side="left")
        ttk.Button(inv_bar, text="Delete Selected Invite", command=self._delete_selected_invite).pack(side="right", padx=(4, 0))
        ttk.Button(inv_bar, text="Revoke Selected Invite", command=self._revoke_selected_invite).pack(side="right")

        inv_wrap = ttk.Frame(f_pres, style="Panel.TFrame")
        inv_wrap.pack(fill="x", expand=True)
        inv_cols = ("invite_id", "hint", "role", "status", "egress", "expires")
        self._invite_tree = ttk.Treeview(inv_wrap, columns=inv_cols, show="headings", height=3)
        for cid, title, w in (
            ("invite_id", "Invite ID", 135),
            ("hint", "Hint", 110),
            ("role", "Role", 72),
            ("status", "Status", 90),
            ("egress", "Egress", 84),
            ("expires", "Expires (UTC)", 160),
        ):
            self._invite_tree.heading(cid, text=title)
            self._invite_tree.column(cid, width=w, minwidth=60, stretch=False)
        attach_tree_scrollbars(inv_wrap, self._invite_tree)
        self._invite_tree_enhancer = TreeviewEnhancer(self._invite_tree, theme_manager=self.theme)

        # 4. Join a Team Host (Client Pairing with Certificate Pinning)
        f_join = ttk.LabelFrame(
            content,
            text=" 4. Join a Remote TeamHub Host (TLS 1.3 Certificate Pinning) ",
            padding=8,
        )
        f_join.pack(fill="x", pady=(0, 4))

        j0 = ttk.Frame(f_join, style="Panel.TFrame")
        j0.pack(fill="x", pady=(0, 4))
        ttk.Label(j0, text="Invite Code:", width=14).pack(side="left")
        ttk.Entry(j0, textvariable=self.var_join_uri).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(j0, text="Inspect", command=self._inspect_join_invite).pack(side="left")

        j1 = ttk.Frame(f_join, style="Panel.TFrame")
        j1.pack(fill="x", pady=(0, 4))
        ttk.Label(j1, text="Device Name:", width=14).pack(side="left")
        ttk.Entry(j1, textvariable=self.var_join_device, width=22).pack(side="left", padx=(0, 10))
        ttk.Label(j1, text="Your Name:").pack(side="left")
        ttk.Entry(j1, textvariable=self.var_join_display, width=18).pack(side="left", padx=(4, 10))
        self.btn_pair = ttk.Button(
            j1,
            text="Pair & Save Token to Vault",
            style="Accent.TButton",
            command=self._start_client_pair,
        )
        self.btn_pair.pack(side="right")
        ttk.Label(f_join, textvariable=self.var_join_status, style="Muted.TLabel", wraplength=740).pack(anchor="w")

        # 4b. Assist Connected Team Host with Your Local AI Model
        ttk.Separator(f_join, orient="horizontal").pack(fill="x", pady=(6, 6))
        h0 = ttk.Frame(f_join, style="Panel.TFrame")
        h0.pack(fill="x", pady=(0, 4))
        ttk.Label(h0, text="Paired Host:", width=14).pack(side="left")
        self.combo_helper_host = ttk.Combobox(h0, textvariable=self.var_helper_host, state="readonly")
        self.combo_helper_host.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(h0, text="Reload", command=self._refresh_paired_hosts).pack(side="left")

        h1 = ttk.Frame(f_join, style="Panel.TFrame")
        h1.pack(fill="x", pady=(0, 4))
        ttk.Label(h1, text="Local AI URL:", width=14).pack(side="left")
        ttk.Entry(h1, textvariable=self.var_helper_api_url, width=26).pack(side="left", padx=(0, 8))
        ttk.Label(h1, text="Model:").pack(side="left")
        ttk.Entry(h1, textvariable=self.var_helper_model, width=24).pack(side="left", fill="x", expand=True, padx=(4, 8))
        ttk.Label(h1, text="WS:").pack(side="left")
        ttk.Entry(h1, textvariable=self.var_helper_ws, width=12).pack(side="left", padx=(4, 0))

        h2 = ttk.Frame(f_join, style="Panel.TFrame")
        h2.pack(fill="x", pady=(0, 2))
        self.btn_helper_start = ttk.Button(
            h2,
            text="Start Assisting Host (AI Helper)",
            style="Accent.TButton",
            command=self._start_assisting_host,
        )
        self.btn_helper_start.pack(side="left", padx=(0, 6))
        self.btn_helper_stop = ttk.Button(
            h2,
            text="Stop Assisting",
            command=self._stop_assisting_host,
        )
        self.btn_helper_stop.pack(side="left")
        ttk.Label(f_join, textvariable=self.var_helper_status, style="Muted.TLabel", wraplength=740).pack(
            anchor="w", pady=(3, 0)
        )

        # 5. Isolated Sessions, Leases & 11-Step Promotion Queue (Phase C2)
        f_c2 = ttk.LabelFrame(
            content,
            text=" 5. Isolated Sessions & 11-Step Promotion Queue (Phase C2 — Canonical Protection) ",
            padding=8,
        )
        f_c2.pack(fill="x", pady=(6, 4))

        s_bar = ttk.Frame(f_c2, style="Panel.TFrame")
        s_bar.pack(fill="x", pady=(0, 4))
        ttk.Label(s_bar, text="Isolated Member Sessions:", style="Muted.TLabel").pack(side="left")
        ttk.Button(s_bar, text="Cleanup Session", command=self._cleanup_selected_session).pack(side="right", padx=(4, 0))
        ttk.Button(s_bar, text="Submit for Promotion", command=self._submit_selected_session).pack(side="right", padx=(4, 0))
        ttk.Button(s_bar, text="+ New Isolated Session", command=self._create_local_session).pack(side="right")

        s_wrap = ttk.Frame(f_c2, style="Panel.TFrame")
        s_wrap.pack(fill="x", expand=True)
        s_cols = ("session_id", "workspace", "owner", "mode", "state", "updated")
        self._session_tree = ttk.Treeview(s_wrap, columns=s_cols, show="headings", height=4)
        for cid, title, w in (
            ("session_id", "Session ID", 150),
            ("workspace", "Workspace", 100),
            ("owner", "Owner Actor", 120),
            ("mode", "Isolation Mode", 115),
            ("state", "State", 95),
            ("updated", "Updated (UTC)", 140),
        ):
            self._session_tree.heading(cid, text=title)
            self._session_tree.column(cid, width=w, minwidth=60, stretch=False)
        attach_tree_scrollbars(s_wrap, self._session_tree)
        self._session_tree_enhancer = TreeviewEnhancer(self._session_tree, theme_manager=self.theme)

        p_bar = ttk.Frame(f_c2, style="Panel.TFrame")
        p_bar.pack(fill="x", pady=(8, 4))
        ttk.Label(p_bar, text="Promotion Queue (Pre-Backup + Fencing Token + Crash Recovery):", style="Muted.TLabel").pack(side="left")
        ttk.Button(p_bar, text="Recover Incomplete", command=self._recover_promotions).pack(side="right", padx=(4, 0))
        ttk.Button(p_bar, text="Execute Apply", style="Accent.TButton", command=self._execute_selected_promotion).pack(side="right", padx=(4, 0))
        ttk.Button(p_bar, text="Approve Changeset", command=self._approve_selected_promotion).pack(side="right")

        p_wrap = ttk.Frame(f_c2, style="Panel.TFrame")
        p_wrap.pack(fill="x", expand=True)
        p_cols = ("promotion_id", "session_id", "status", "fencing", "ops", "sha256")
        self._promo_tree = ttk.Treeview(p_wrap, columns=p_cols, show="headings", height=4)
        for cid, title, w in (
            ("promotion_id", "Promotion ID", 130),
            ("session_id", "Session ID", 135),
            ("status", "Status", 130),
            ("fencing", "Fence #", 65),
            ("ops", "Ops", 45),
            ("sha256", "change_set_sha256", 180),
        ):
            self._promo_tree.heading(cid, text=title)
            self._promo_tree.column(cid, width=w, minwidth=45, stretch=False)
        attach_tree_scrollbars(p_wrap, self._promo_tree)
        self._promo_tree_enhancer = TreeviewEnhancer(self._promo_tree, theme_manager=self.theme)
        ttk.Label(f_c2, textvariable=self.var_c2_status, style="Muted.TLabel", wraplength=740).pack(anchor="w", pady=(4, 0))

        self._refresh_transport_controls()
        self._load_existing_cert_info()
        self._refresh_paired_hosts()
        self._sync_helper_ui()
        self.refresh_state()
        self._refresh_scroll()

    # ------------------------------------------------------------------
    # State & Config Bridge
    # ------------------------------------------------------------------
    def _on_auto_tls_toggled(self) -> None:
        if self.var_auto_tls.get():
            self.var_behind_proxy.set(False)
        self._refresh_transport_controls()

    def _on_behind_proxy_toggled(self) -> None:
        if self.var_behind_proxy.get():
            self.var_auto_tls.set(False)
        self._refresh_transport_controls()

    def _refresh_transport_controls(self) -> None:
        enabled = bool(self.var_team_host.get())
        st = "normal" if enabled else "disabled"
        try:
            self.chk_auto_tls.configure(state=st)
            self.chk_behind_proxy.configure(state=st)
        except Exception:
            pass

    def _load_existing_cert_info(self) -> None:
        try:
            from lapo.team.tls import compute_cert_der_sha256, get_default_tls_dir

            cert_file = get_default_tls_dir() / "server.crt"
            if cert_file.is_file():
                fp = compute_cert_der_sha256(cert_file)
                self._current_cert_sha256 = fp
                self.var_cert_fp.set(fp)
                self.var_cert_meta.set(f"Active cert: {cert_file}")
            else:
                self._current_cert_sha256 = ""
                self.var_cert_fp.set("(No Auto-TLS cert yet — click 'Ensure Cert' or start Team Host)")
                self.var_cert_meta.set("")
        except Exception as exc:
            self.var_cert_meta.set(f"TLS cert inspect error: {exc}")

    def _ensure_cert(self) -> None:
        try:
            mcp_cfg = self._get_current_mcp_config() if self._get_current_mcp_config else McpConfig()
            bind_host = resolve_effective_bind_host(mcp_cfg)
            ips = [bind_host] if bind_host not in ("0.0.0.0", "::") else []
            lan = detect_local_lan_ip()
            if lan and lan not in ips:
                ips.append(lan)
            info = ensure_auto_tls_certificate(
                hostnames=list(mcp_cfg.allowed_hosts or []),
                ip_addresses=ips,
                force_rotate=False,
            )
            self._current_cert_sha256 = info.sha256_fingerprint
            self.var_cert_fp.set(info.sha256_fingerprint)
            self.var_cert_meta.set(f"Ready ({info.backend}) — {info.cert_path}")
        except Exception as exc:
            messagebox.showerror("Auto-TLS Error", str(exc), parent=self.dialog)

    def _rotate_cert(self) -> None:
        ok = messagebox.askyesno(
            "Rotate TeamHub TLS Certificate?",
            "Rotating the ECDSA P-256 certificate creates a brand-new SHA-256 fingerprint.\n"
            "All previously pinned Team clients MUST explicitly re-pin / re-pair.\n\n"
            "Continue?",
            parent=self.dialog,
        )
        if not ok:
            return
        try:
            mcp_cfg = self._get_current_mcp_config() if self._get_current_mcp_config else McpConfig()
            bind_host = resolve_effective_bind_host(mcp_cfg)
            ips = [bind_host] if bind_host not in ("0.0.0.0", "::") else []
            lan = detect_local_lan_ip()
            if lan and lan not in ips:
                ips.append(lan)
            info = ensure_auto_tls_certificate(
                hostnames=list(mcp_cfg.allowed_hosts or []),
                ip_addresses=ips,
                force_rotate=True,
            )
            self._current_cert_sha256 = info.sha256_fingerprint
            self.var_cert_fp.set(info.sha256_fingerprint)
            self.var_cert_meta.set(f"Rotated ({info.backend}) — restart MCP Server to serve new cert.")
        except Exception as exc:
            messagebox.showerror("Rotate TLS Error", str(exc), parent=self.dialog)

    def _copy_cert_pin(self) -> None:
        if not self._current_cert_sha256:
            return
        try:
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(self._current_cert_sha256)
            self.var_cert_meta.set("Copied SHA-256 certificate pin to clipboard.")
        except Exception:
            pass

    def _generate_invite(self) -> None:
        try:
            if not self._current_cert_sha256 and not self.var_behind_proxy.get():
                self._ensure_cert()
            if not self._current_cert_sha256 and not self.var_behind_proxy.get():
                return
            mcp_cfg = self._get_current_mcp_config() if self._get_current_mcp_config else McpConfig()
            host = self.var_inv_host.get().strip() or detect_local_lan_ip() or "127.0.0.1"
            ws_list = [x.strip() for x in self.var_inv_ws.get().replace("\n", ",").split(",") if x.strip()]
            ttl = max(60, int(self.var_inv_ttl.get().strip() or "900"))
            res = self._team_manager.create_invite(
                host=host,
                port=mcp_cfg.port,
                cert_sha256=self._current_cert_sha256,
                scheme="https",
                mcp_path=mcp_cfg.path,
                display_name_hint=self.var_inv_name.get().strip(),
                role="observer",
                allowed_workspaces=ws_list,
                llm_egress_policy=self.var_inv_egress.get().strip() or LLM_EGRESS_LOCAL_ONLY,
                ttl_seconds=ttl,
                created_by="local:owner",
            )
            uri = str(res["invite_uri"])
            self.var_last_invite_uri.set(uri)
            self.var_invite_status.set(
                f"Single-use Observer invite created ({res['invite']['invite_id']}); expires {res['invite']['expires_utc']}."
            )
            self._copy_invite_uri()
            self.refresh_state()
        except Exception as exc:
            messagebox.showerror("Invite Generation Error", str(exc), parent=self.dialog)

    def _copy_invite_uri(self) -> None:
        uri = self.var_last_invite_uri.get().strip()
        if not uri:
            return
        try:
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(uri)
            self.var_invite_status.set("Single-use invite URI copied to clipboard (share privately — expires after 1 use).")
        except Exception:
            pass

    def refresh_state(self) -> None:
        try:
            snap = self._team_manager.get_snapshot(
                cert_sha256=self._current_cert_sha256,
                host_mode=self.var_team_host.get(),
            )
            c = snap.get("counts") or {}
            self.var_counts.set(
                f"Members: {c.get('members_active', 0)} | "
                f"Connected: {c.get('devices_connected', 0)} | "
                f"Idle: {c.get('devices_idle', 0)} | "
                f"Active Invites: {c.get('invites_active', 0)}"
            )
            if self._device_tree is not None:
                for item in self._device_tree.get_children():
                    self._device_tree.delete(item)
                for dev in snap.get("devices") or []:
                    self._device_tree.insert(
                        "",
                        "end",
                        iid=str(dev["device_id"]),
                        values=(
                            dev["device_id"],
                            f"{dev['display_name']} ({dev['member_id']})",
                            dev["device_name"],
                            dev["role"],
                            dev["presence"],
                            dev["last_workspace"] or "(all)",
                            dev["llm_egress_policy"],
                            str(dev["last_seen_utc"])[:19].replace("T", " "),
                        ),
                    )
            if self._invite_tree is not None:
                for item in self._invite_tree.get_children():
                    self._invite_tree.delete(item)
                for inv in reversed(snap.get("invites") or []):
                    if inv["revoked"]:
                        st = "revoked"
                    elif inv["used"]:
                        st = "used"
                    elif inv["expired"]:
                        st = "expired"
                    else:
                        st = "active"
                    self._invite_tree.insert(
                        "",
                        "end",
                        iid=str(inv["invite_id"]),
                        values=(
                            inv["invite_id"],
                            inv["display_name_hint"] or "-",
                            inv["role"],
                            st,
                            inv["llm_egress_policy"],
                            str(inv["expires_utc"])[:19].replace("T", " "),
                        ),
                    )
            if self._session_tree is not None:
                for item in self._session_tree.get_children():
                    self._session_tree.delete(item)
                for sess in reversed(self._session_manager.list_sessions()):
                    self._session_tree.insert(
                        "",
                        "end",
                        iid=str(sess["session_id"]),
                        values=(
                            sess["session_id"],
                            sess["workspace_alias"],
                            sess["owner_actor_id"],
                            sess["isolation_mode"],
                            sess["state"],
                            str(sess.get("updated_utc") or "")[:19].replace("T", " "),
                        ),
                    )
            if self._promo_tree is not None:
                for item in self._promo_tree.get_children():
                    self._promo_tree.delete(item)
                for pr in reversed(self._promotion_service.list_promotions()):
                    pid = str(pr.get("promotion_id") or "")
                    if not pid:
                        continue
                    self._promo_tree.insert(
                        "",
                        "end",
                        iid=pid,
                        values=(
                            pid,
                            str(pr.get("session_id") or ""),
                            str(pr.get("status") or ""),
                            str(pr.get("fencing_token") or ""),
                            str(pr.get("operation_count") or 0),
                            str(pr.get("change_set_sha256") or "")[:24] + "...",
                        ),
                    )
            for enh_attr in (
                "_device_tree_enhancer",
                "_invite_tree_enhancer",
                "_session_tree_enhancer",
                "_promo_tree_enhancer",
            ):
                enh = getattr(self, enh_attr, None)
                if enh is not None:
                    enh.reapply_zebra_tags()
        except Exception:
            pass

    def _revoke_selected_device(self) -> None:
        if self._device_tree is None:
            return
        sel = self._device_tree.selection()
        if not sel:
            messagebox.showinfo("Select Device", "Select a paired device row first.", parent=self.dialog)
            return
        dev_id = str(sel[0])
        if not messagebox.askyesno("Revoke Device", f"Immediately revoke device '{dev_id}' and invalidate its Vault token?", parent=self.dialog):
            return
        res = self._team_manager.revoke_device(dev_id, actor_id="local:owner", reason="revoked_from_gui")
        if res.get("ok"):
            self.refresh_state()
        else:
            messagebox.showerror("Revoke Failed", str(res.get("error") or "Unknown error"), parent=self.dialog)

    def _revoke_selected_member(self) -> None:
        if self._device_tree is None:
            return
        sel = self._device_tree.selection()
        if not sel:
            messagebox.showinfo("Select Member", "Select a device row belonging to the member to revoke.", parent=self.dialog)
            return
        dev_id = str(sel[0])
        snap = self._team_manager.get_snapshot()
        match = next((d for d in snap.get("devices") or [] if d["device_id"] == dev_id), None)
        if not match:
            return
        mem_id = str(match["member_id"])
        if not messagebox.askyesno(
            "Revoke Member",
            f"Immediately revoke member '{mem_id}' and ALL their paired devices?",
            parent=self.dialog,
        ):
            return
        res = self._team_manager.revoke_member(mem_id, actor_id="local:owner", reason="member_revoked_from_gui")
        if res.get("ok"):
            self.refresh_state()
        else:
            messagebox.showerror("Revoke Failed", str(res.get("error") or "Unknown error"), parent=self.dialog)

    def _revoke_selected_invite(self) -> None:
        if self._invite_tree is None:
            return
        sel = self._invite_tree.selection()
        if not sel:
            return
        inv_id = str(sel[0])
        self._team_manager.revoke_invite(inv_id, actor_id="local:owner", reason="revoked_from_gui")
        self.refresh_state()

    def _delete_selected_device(self) -> None:
        if self._device_tree is None:
            return
        sel = self._device_tree.selection()
        if not sel:
            messagebox.showinfo("Select Device", "Select a device row to delete first.", parent=self.dialog)
            return
        dev_id = str(sel[0])
        if not messagebox.askyesno(
            "Delete Device",
            f"Revoke & permanently remove device '{dev_id}' from the TeamHub table?\n"
            "(Its Vault token will be scrubbed and the action remains recorded in team_audit.jsonl.)",
            parent=self.dialog,
        ):
            return
        res = self._team_manager.delete_device(dev_id, actor_id="local:owner", reason="deleted_from_gui")
        if res.get("ok"):
            self.refresh_state()
        else:
            messagebox.showerror("Delete Failed", str(res.get("error") or "Unknown error"), parent=self.dialog)

    def _delete_selected_invite(self) -> None:
        if self._invite_tree is None:
            return
        sel = self._invite_tree.selection()
        if not sel:
            messagebox.showinfo("Select Invite", "Select an invite row to delete first.", parent=self.dialog)
            return
        inv_id = str(sel[0])
        res = self._team_manager.delete_invite(inv_id, actor_id="local:owner", reason="deleted_from_gui")
        if res.get("ok"):
            self.refresh_state()
        else:
            messagebox.showerror("Delete Failed", str(res.get("error") or "Unknown error"), parent=self.dialog)

    def _purge_inactive_records(self) -> None:
        if not messagebox.askyesno(
            "Clear Inactive Records",
            "Remove all revoked devices/members and all used/revoked/expired invites from the tables?\n"
            "(Active connected devices and active invites are NOT affected; audit history is preserved.)",
            parent=self.dialog,
        ):
            return
        res = self._team_manager.purge_inactive(actor_id="local:owner")
        self.refresh_state()
        messagebox.showinfo(
            "Cleanup Complete",
            f"Removed {res.get('removed_devices', 0)} revoked device(s), "
            f"{res.get('removed_members', 0)} member(s), and {res.get('removed_invites', 0)} inactive invite(s).",
            parent=self.dialog,
        )

    def _inspect_join_invite(self) -> None:
        raw = self.var_join_uri.get().strip()
        try:
            parsed = decode_invite_code(raw)
            self.var_join_status.set(
                f"Valid Invite: {parsed['scheme']}://{parsed['host']}:{parsed['port']}{parsed.get('mcp_path', '/mcp')} | "
                f"Role={parsed.get('role', 'observer')} | Pin={parsed['cert_sha256'][:16]}... | "
                f"Egress={parsed.get('llm_egress_policy', 'local_only')}"
            )
        except Exception as exc:
            self.var_join_status.set(f"Invalid Invite Code: {exc}")

    def _start_client_pair(self) -> None:
        raw = self.var_join_uri.get().strip()
        if not raw:
            messagebox.showwarning("Invite Required", "Paste a lapo-invite://v1?... code first.", parent=self.dialog)
            return
        dev_name = self.var_join_device.get().strip() or f"{socket.gethostname()}-LAPO"
        disp_name = self.var_join_display.get().strip()
        self.btn_pair.configure(state="disabled")
        self.var_join_status.set("Connecting over TLS 1.3 and verifying SHA-256 certificate pin...")

        def _worker() -> None:
            try:
                res = pair_with_team_host(
                    raw,
                    device_name=dev_name,
                    display_name=disp_name,
                )
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}

            def _done() -> None:
                try:
                    self.btn_pair.configure(state="normal")
                    if res.get("ok"):
                        self.var_join_uri.set("")
                        self.var_join_status.set(
                            f"Paired securely ({res.get('tls_version', 'TLS')}) as {res.get('actor_id')} "
                            f"[{res.get('role')}] — encrypted token saved to Vault ({res.get('vault_key_id')})."
                        )
                        self._refresh_paired_hosts(select_key_id=str(res.get("vault_key_id") or ""))
                        messagebox.showinfo("TeamHub Paired", self.var_join_status.get(), parent=self.dialog)
                    else:
                        self.var_join_status.set(f"Pairing failed: {res.get('error')}")
                        messagebox.showerror("Pairing Failed", str(res.get("error")), parent=self.dialog)
                except Exception:
                    pass

            try:
                self.dialog.after(0, _done)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name="lapo-team-pair").start()

    # ------------------------------------------------------------------
    # Client AI Helper ("Start Assisting Host") Actions
    # ------------------------------------------------------------------
    def _refresh_paired_hosts(self, *, select_key_id: str = "") -> None:
        try:
            hosts = list_paired_team_hosts()
        except Exception:
            hosts = []
        self._paired_hosts_by_label = {h.display_label: h for h in hosts}
        labels = list(self._paired_hosts_by_label.keys())
        if self.combo_helper_host is not None:
            try:
                self.combo_helper_host.configure(values=labels)
            except Exception:
                pass
        chosen = ""
        if select_key_id:
            for lbl, info in self._paired_hosts_by_label.items():
                if info.vault_key_id == select_key_id:
                    chosen = lbl
                    break
        if not chosen and self.var_helper_host.get() in self._paired_hosts_by_label:
            chosen = self.var_helper_host.get()
        if not chosen and labels:
            chosen = labels[0]
        self.var_helper_host.set(chosen)
        if chosen and not self.var_helper_ws.get().strip():
            info = self._paired_hosts_by_label[chosen]
            if info.allowed_workspaces:
                self.var_helper_ws.set(info.allowed_workspaces[0])
        self._sync_helper_ui()

    def _sync_helper_ui(self, stats: Optional[Dict[str, Any]] = None) -> None:
        helper = (
            self._team_helper_host.get_team_helper()
            if (self._team_helper_host is not None and hasattr(self._team_helper_host, "get_team_helper"))
            else None
        )
        running = bool(helper is not None and getattr(helper, "is_running", False))
        cur_stats = stats if isinstance(stats, dict) else (helper.get_stats() if helper is not None else None)
        if isinstance(cur_stats, dict):
            running = bool(cur_stats.get("running", running))
            st_txt = str(cur_stats.get("last_status") or ("Running" if running else "Stopped"))
            err_txt = str(cur_stats.get("last_error") or "").strip()
            self.var_helper_status.set(f"{st_txt} | Error: {err_txt}" if err_txt else st_txt)
        try:
            if self.btn_helper_start is not None:
                self.btn_helper_start.configure(
                    state="disabled" if (running or not self._paired_hosts_by_label) else "normal"
                )
            if self.btn_helper_stop is not None:
                self.btn_helper_stop.configure(state="normal" if running else "disabled")
        except Exception:
            pass

    def _start_assisting_host(self) -> None:
        lbl = self.var_helper_host.get().strip()
        info = self._paired_hosts_by_label.get(lbl)
        if info is None:
            messagebox.showwarning(
                "No Paired Host",
                "Pair with a TeamHub Host using a lapo-invite://v1?... code first.",
                parent=self.dialog,
            )
            return
        api_url = self.var_helper_api_url.get().strip()
        model_name = self.var_helper_model.get().strip()
        ws_alias = self.var_helper_ws.get().strip()
        if not api_url or not model_name:
            messagebox.showwarning(
                "Local Model Required",
                "Enter your local AI API URL (e.g. http://127.0.0.1:47831/v1) and active Model ID first.",
                parent=self.dialog,
            )
            return
        if self._team_helper_host is None or not hasattr(self._team_helper_host, "start_team_helper"):
            messagebox.showerror("Unavailable", "Main window helper controller is unavailable.", parent=self.dialog)
            return
        local_llm = (
            self._team_helper_host.get_active_local_llm_settings()
            if hasattr(self._team_helper_host, "get_active_local_llm_settings")
            else {}
        )

        def _on_stats(st: Dict[str, Any]) -> None:
            try:
                if self.dialog.winfo_exists():
                    self.dialog.after(0, lambda: self._sync_helper_ui(st))
            except Exception:
                pass

        try:
            self._team_helper_host.start_team_helper(
                host_info=info,
                local_api_base_url=api_url,
                local_model=model_name,
                local_api_key=str(local_llm.get("api_key") or ""),
                workspace_alias=ws_alias,
                on_stats=_on_stats,
            )
            self._sync_helper_ui()
        except Exception as exc:
            self.var_helper_status.set(f"Cannot start assistant: {exc}")
            messagebox.showerror("TeamHub Assistant Blocked", str(exc), parent=self.dialog)

    def _stop_assisting_host(self) -> None:
        if self._team_helper_host is not None and hasattr(self._team_helper_host, "stop_team_helper"):
            self._team_helper_host.stop_team_helper()
        self.var_helper_status.set("TeamHub AI Helper stopped.")
        self._sync_helper_ui()

    # ------------------------------------------------------------------
    # Phase C2 Session & Promotion GUI Actions
    # ------------------------------------------------------------------
    def _create_local_session(self) -> None:
        if self.workspace_dir is None or not self.workspace_dir.is_dir():
            messagebox.showwarning("Workspace Required", "Select a valid Canonical workspace first.", parent=self.dialog)
            return
        res = self._session_manager.create_session(
            workspace_alias=self.workspace_dir.name,
            canonical_dir=self.workspace_dir,
            owner_actor_id="local:owner",
            allow_dirty_snapshot=False,
        )
        if not res.get("ok") and res.get("status") == "canonical_dirty":
            if messagebox.askyesno(
                "Canonical Git Tree Is Dirty",
                "Canonical workspace has uncommitted/untracked changes.\n"
                "Create an explicit hashed Working-Tree Snapshot Session instead?",
                parent=self.dialog,
            ):
                res = self._session_manager.create_session(
                    workspace_alias=self.workspace_dir.name,
                    canonical_dir=self.workspace_dir,
                    owner_actor_id="local:owner",
                    allow_dirty_snapshot=True,
                )
        if res.get("ok"):
            s = res["session"]
            self.var_c2_status.set(f"Created isolated session {s['session_id']} ({s['isolation_mode']}) at {s['session_dir']}")
            self.refresh_state()
        else:
            messagebox.showerror("Session Error", str(res.get("error") or "Failed to create session"), parent=self.dialog)

    def _submit_selected_session(self) -> None:
        if self._session_tree is None:
            return
        sel = self._session_tree.selection()
        if not sel:
            messagebox.showinfo("Select Session", "Select an ACTIVE session row first.", parent=self.dialog)
            return
        sid = str(sel[0])
        res = self._promotion_service.submit_for_promotion(
            sid,
            submitter_actor_id="local:owner",
            require_independent_approval=True,
        )
        if res.get("ok"):
            self.var_c2_status.set(
                f"Submitted {res['promotion_id']} (fencing_token={res['fencing_token']}, "
                f"ops={res['operation_count']}) — awaiting approval."
            )
            self.refresh_state()
        else:
            messagebox.showwarning("Promotion Submission", str(res.get("error") or res.get("status")), parent=self.dialog)
            self.refresh_state()

    def _cleanup_selected_session(self) -> None:
        if self._session_tree is None:
            return
        sel = self._session_tree.selection()
        if not sel:
            return
        sid = str(sel[0])
        res = self._session_manager.cleanup_session(sid, force=False)
        if not res.get("ok") and res.get("status") == "session_in_use":
            if messagebox.askyesno("Force Cleanup?", f"Session '{sid}' is still active. Force delete it?", parent=self.dialog):
                res = self._session_manager.cleanup_session(sid, force=True)
        self.var_c2_status.set(f"Session {sid}: {res.get('status') or res.get('error')}")
        self.refresh_state()

    def _approve_selected_promotion(self) -> None:
        if self._promo_tree is None:
            return
        sel = self._promo_tree.selection()
        if not sel:
            messagebox.showinfo("Select Promotion", "Select a promotion in AWAITING_APPROVAL state.", parent=self.dialog)
            return
        pid = str(sel[0])
        match = next((p for p in self._promotion_service.list_promotions() if p.get("promotion_id") == pid), None)
        if not match:
            return
        res = self._promotion_service.approve_promotion(
            pid,
            approver_actor_id="local:owner",
            expected_change_set_sha256=str(match.get("change_set_sha256") or ""),
            owner_override=True,
            reason="approved_from_team_hub_gui",
        )
        if res.get("ok"):
            self.var_c2_status.set(f"Approved {pid} bound to change_set_sha256={str(match.get('change_set_sha256'))[:16]}...")
            self.refresh_state()
        else:
            messagebox.showerror("Approval Rejected", str(res.get("error")), parent=self.dialog)

    def _execute_selected_promotion(self) -> None:
        if self._promo_tree is None:
            return
        sel = self._promo_tree.selection()
        if not sel:
            messagebox.showinfo("Select Promotion", "Select an APPROVED promotion to apply to Canonical.", parent=self.dialog)
            return
        pid = str(sel[0])
        match = next((p for p in self._promotion_service.list_promotions() if p.get("promotion_id") == pid), None)
        if not match:
            return
        res = self._promotion_service.execute_promotion(
            pid,
            fencing_token=int(match.get("fencing_token") or 0),
            idempotency_key=f"gui_exec_{pid}",
        )
        if res.get("ok"):
            self.var_c2_status.set(
                f"Committed {pid} to Canonical ({res.get('applied_count')} op(s), backup={res.get('backup_id')})."
            )
            self.refresh_state()
        else:
            messagebox.showerror("Promotion Execute Failed", str(res.get("error")), parent=self.dialog)
            self.refresh_state()

    def _recover_promotions(self) -> None:
        res = self._promotion_service.recover_incomplete_promotions()
        self.var_c2_status.set(f"Crash recovery checked incomplete promotions: recovered={res.get('recovered_count', 0)}.")
        self.refresh_state()

    def apply_to_mcp_config(self, mcp_cfg: McpConfig) -> McpConfig:
        """Merge TeamHub Phase C1/C2 settings onto `McpConfig` and validate transport security."""
        team_host = bool(self.var_team_host.get())
        auto_tls = bool(self.var_auto_tls.get())
        behind_proxy = bool(self.var_behind_proxy.get())
        egress = (self.var_egress_policy.get() or LLM_EGRESS_LOCAL_ONLY).strip().lower()
        ttl = max(60, min(int(self.var_invite_ttl.get().strip() or "900"), 86400))
        pull_mirror = bool(self.var_pull_mirror.get())

        if team_host:
            bind_host = resolve_effective_bind_host(mcp_cfg)
            validate_team_transport_security(
                host=bind_host,
                team_host_mode=True,
                auto_tls=auto_tls,
                behind_tls_proxy=behind_proxy,
                trusted_proxy_ips=mcp_cfg.allowed_client_ips,
            )

        mcp_cfg.team_host_mode = team_host
        mcp_cfg.auto_tls = auto_tls
        mcp_cfg.behind_tls_proxy = behind_proxy
        mcp_cfg.team_llm_egress_policy = egress
        mcp_cfg.team_invite_ttl_seconds = ttl
        mcp_cfg.team_pull_mirror_enabled = pull_mirror
        return mcp_cfg

    def reset_defaults(self) -> None:
        self.var_team_host.set(False)
        self.var_auto_tls.set(True)
        self.var_behind_proxy.set(False)
        self.var_egress_policy.set(LLM_EGRESS_LOCAL_ONLY)
        self.var_invite_ttl.set("900")
        self.var_pull_mirror.set(False)
        self._refresh_transport_controls()
