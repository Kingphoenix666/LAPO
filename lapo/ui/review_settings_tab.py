"""
Multi-Agent Review & Observer Settings Tab for LAPO SettingsDialog.

Manages `review_policy.json` (Authority Mode, Delivery Policy, Review Gate,
and dynamic N-observer configuration supporting both external MCP observers
and internal API Runner providers). Includes:
- Encrypted `provider_api_keys` Vault manager (Windows DPAPI / POSIX 0600)
- Live `/models` discovery & bulk multi-model import from any OpenAI-compatible
  or Gemini endpoint (NVIDIA NIM, OpenRouter, 9Router, OpenAI, Gemini, DeepSeek,
  Groq, local servers, or custom URLs)
- Automatic per-model Context Window detection & configurable Fresh-Chat Reset
  threshold (e.g. 80% — resets to a fresh chat cleanly with zero summary overhead).
"""

from __future__ import annotations

import json
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from lapo.config import RuntimeConfig
from lapo.mcp.credentials import CredentialStore, get_default_credential_vault_path
from lapo.models import atomic_write_json, read_json_safe
from lapo.review.arbiter import (
    VALID_AUTHORITY_MODES,
    VALID_DELIVERY_POLICIES,
    ArbiterPolicy,
)
from lapo.review.gate import SUPPORTED_REVIEW_GATE_MODES
from lapo.review.providers.base import (
    VALID_LAYA_TIERS,
    ObserverProviderConfig,
    format_laya_tiers,
    normalize_laya_tiers,
)
from lapo.review.providers.discovery import (
    PROVIDER_PRESETS,
    PROVIDER_PRESETS_BY_LABEL,
    fetch_provider_models,
    format_context_window,
    infer_known_context_window,
    make_unique_observer_id,
    normalize_provider_base_url,
    parse_context_window_input,
)
from lapo.ui.treeview_helpers import TreeviewEnhancer, attach_tree_scrollbars


def _normalize_observer_key(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if text.startswith("observer:"):
        text = text[9:].strip()
    cleaned = "".join(ch for ch in text if ch.isalnum() or ch in ("_", "-", "."))
    return cleaned[:48]


def _normalize_vault_key_id(raw: str) -> str:
    cleaned = "".join(ch for ch in str(raw or "").strip() if ch.isalnum() or ch in ("_", "-", ".", ":"))
    return cleaned[:96]


def _parse_reset_pct_input(raw: Any) -> float:
    text = str(raw if raw is not None else "80").strip().rstrip("%")
    try:
        val = float(text or "80")
    except ValueError as exc:
        raise ValueError(f"Invalid Reset Threshold '{raw}'. Enter a percentage between 40 and 95 (e.g. 80).") from exc
    if val > 1.0:
        val = val / 100.0
    if not (0.40 <= val <= 0.95):
        raise ValueError("Fresh-Chat Reset threshold must be between 40% and 95% (recommended: 80%).")
    return round(val, 4)


def _center_modal(win: tk.Toplevel, parent: tk.Misc, *, min_w: int = 560, min_h: int = 380) -> None:
    try:
        win.update_idletasks()
        parent.update_idletasks()
        sw = max(800, int(win.winfo_screenwidth()))
        sh = max(600, int(win.winfo_screenheight()))
        req_w = max(min_w, int(win.winfo_reqwidth()) + 24)
        req_h = max(min_h, int(win.winfo_reqheight()) + 24)
        w = min(int(sw * 0.92), req_w)
        h = min(int(sh * 0.88), req_h)
        px = int(parent.winfo_rootx())
        py = int(parent.winfo_rooty())
        pw = int(parent.winfo_width())
        ph = int(parent.winfo_height())
        x = max(12, min(sw - w - 12, px + (pw - w) // 2))
        y = max(12, min(sh - h - 48, py + (ph - h) // 2))
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.minsize(min(w, min_w), min(h, min_h))
    except Exception:
        pass


# ----------------------------------------------------------------------
# Provider API Keys Vault Dialog (`provider_api_keys`)
# ----------------------------------------------------------------------
class _ProviderVaultDialog(tk.Toplevel):
    """Manage encrypted upstream provider API keys (`provider_api_keys` category in CredentialStore)."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        vault: CredentialStore,
        theme_manager: Any = None,
    ) -> None:
        super().__init__(parent)
        self.title("Provider API Keys Vault (Encrypted — Never Stored in Workspace)")
        self._vault = vault
        self._theme = theme_manager
        if theme_manager is not None:
            theme_manager.style_toplevel(self)
        self.grab_set()

        self.var_key_id = tk.StringVar(value="")
        self.var_secret = tk.StringVar(value="")
        self.var_url_hint = tk.StringVar(value="")
        self.var_show = tk.BooleanVar(value=False)
        self.var_status = tk.StringVar(
            value="Keys are encrypted via Windows DPAPI / POSIX 0600 outside your workspace. Only Key IDs are written to review_policy.json."
        )

        body = ttk.Frame(self, style="Panel.TFrame", padding=12)
        body.pack(fill="both", expand=True)

        f_list = ttk.LabelFrame(body, text=" Saved Provider API Keys ", padding=8)
        f_list.pack(fill="both", expand=True, pady=(0, 8))

        wrap = ttk.Frame(f_list, style="Panel.TFrame")
        wrap.pack(fill="both", expand=True, pady=(0, 6))
        cols = ("key_id", "status", "fingerprint", "base_url", "updated")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", height=6, selectmode="browse")
        self.tree.heading("key_id", text="Vault Key ID")
        self.tree.heading("status", text="Status")
        self.tree.heading("fingerprint", text="SHA-256 Fingerprint")
        self.tree.heading("base_url", text="Endpoint Hint")
        self.tree.heading("updated", text="Updated (UTC)")
        self.tree.column("key_id", width=165, anchor="w")
        self.tree.column("status", width=80, anchor="center")
        self.tree.column("fingerprint", width=155, anchor="w")
        self.tree.column("base_url", width=230, anchor="w")
        self.tree.column("updated", width=150, anchor="w")
        attach_tree_scrollbars(wrap, self.tree)
        self._enhancer = TreeviewEnhancer(self.tree, theme_manager=theme_manager)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        l_btns = ttk.Frame(f_list, style="Panel.TFrame")
        l_btns.pack(fill="x")
        ttk.Button(l_btns, text="Revoke Selected", command=self._revoke_selected).pack(side="left", padx=(0, 6))
        ttk.Button(l_btns, text="Delete Selected", style="Danger.TButton", command=self._delete_selected).pack(side="left")
        ttk.Button(l_btns, text="Refresh", command=self._refresh).pack(side="right")

        f_add = ttk.LabelFrame(body, text=" Add or Update Provider API Key ", padding=8)
        f_add.pack(fill="x", pady=(0, 8))

        r0 = ttk.Frame(f_add, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 4))
        ttk.Label(r0, text="Vault Key ID:", width=16).pack(side="left")
        ttk.Entry(r0, textvariable=self.var_key_id, width=28).pack(side="left", fill="x", expand=True, padx=(0, 8))
        ttk.Label(r0, text="(e.g. provider-nvidia, provider-openrouter)", style="Muted.TLabel").pack(side="left")

        r1 = ttk.Frame(f_add, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 4))
        ttk.Label(r1, text="API Key:", width=16).pack(side="left")
        self.entry_secret = ttk.Entry(r1, textvariable=self.var_secret, show="*")
        self.entry_secret.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Checkbutton(r1, text="Show", variable=self.var_show, command=self._toggle_show).pack(side="left")

        r2 = ttk.Frame(f_add, style="Panel.TFrame")
        r2.pack(fill="x", pady=(0, 6))
        ttk.Label(r2, text="Base URL Hint:", width=16).pack(side="left")
        ttk.Entry(r2, textvariable=self.var_url_hint).pack(side="left", fill="x", expand=True, padx=(0, 8))
        ttk.Button(r2, text="Save / Update Key", style="Accent.TButton", command=self._save_key).pack(side="right")

        ttk.Label(body, textvariable=self.var_status, style="Muted.TLabel", wraplength=740, justify="left").pack(
            anchor="w", pady=(0, 6)
        )
        foot = ttk.Frame(body, style="Panel.TFrame")
        foot.pack(fill="x")
        ttk.Button(foot, text="Close", command=self.destroy).pack(side="right")

        self._refresh()
        self.bind("<Escape>", lambda _e: self.destroy())
        _center_modal(self, parent, min_w=760, min_h=460)

    def _toggle_show(self) -> None:
        self.entry_secret.configure(show="" if self.var_show.get() else "*")

    def _refresh(self) -> None:
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        try:
            records = self._vault.list_records("provider_api_keys", include_revoked=True)
        except Exception as err:
            self.var_status.set(f"Vault read error: {err}")
            return
        for rec in records:
            meta = rec.get("metadata") or {}
            status = "Revoked" if rec.get("revoked") else "Active"
            self.tree.insert(
                "",
                "end",
                iid=str(rec["key_id"]),
                values=(
                    rec["key_id"],
                    status,
                    rec.get("fingerprint") or "-",
                    str(meta.get("base_url") or "-"),
                    str(rec.get("updated_utc") or "")[:19].replace("T", " "),
                ),
            )
        self._enhancer.reapply_zebra_tags()

    def _on_select(self, _event: object = None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        kid = str(sel[0])
        vals = self.tree.item(kid, "values")
        self.var_key_id.set(kid)
        if len(vals) >= 4 and vals[3] != "-":
            self.var_url_hint.set(str(vals[3]))

    def _save_key(self) -> None:
        kid = _normalize_vault_key_id(self.var_key_id.get())
        secret = self.var_secret.get().strip()
        url_hint = self.var_url_hint.get().strip()
        if not kid:
            messagebox.showwarning("Vault Key ID Required", "Enter a Vault Key ID (e.g. provider-nvidia).", parent=self)
            return
        if not secret:
            messagebox.showwarning("API Key Required", "Paste the provider API key to save securely.", parent=self)
            return
        try:
            rec = self._vault.set_secret(
                "provider_api_keys",
                kid,
                secret,
                metadata={"base_url": url_hint} if url_hint else None,
            )
            self.var_secret.set("")
            self.var_status.set(f"Saved encrypted API key '{rec.key_id}' ({rec.fingerprint}) in Vault.")
            self._refresh()
        except Exception as err:
            messagebox.showerror("Vault Save Error", str(err), parent=self)

    def _revoke_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        kid = str(sel[0])
        if not messagebox.askyesno("Revoke API Key", f"Revoke Vault key '{kid}'? Observers using it will stop authenticating.", parent=self):
            return
        try:
            self._vault.revoke_secret("provider_api_keys", kid, reason="revoked_in_gui")
            self.var_status.set(f"Revoked '{kid}'.")
            self._refresh()
        except Exception as err:
            messagebox.showerror("Revoke Error", str(err), parent=self)

    def _delete_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        kid = str(sel[0])
        if not messagebox.askyesno("Delete API Key", f"Permanently delete Vault key '{kid}'?", parent=self):
            return
        try:
            self._vault.delete_secret("provider_api_keys", kid)
            self.var_status.set(f"Deleted '{kid}' from Vault.")
            self._refresh()
        except Exception as err:
            messagebox.showerror("Delete Error", str(err), parent=self)


# ----------------------------------------------------------------------
# Unified Fetch & Per-Model Observer Import Dialog (NVIDIA / OpenRouter / 9Router / Any API)
# ----------------------------------------------------------------------
class _BulkApiImportDialog(tk.Toplevel):
    """
    Connect to any OpenAI-compatible or Gemini API endpoint with an API key (saved encrypted
    in CredentialStore), fetch its `/models` catalog with detected context windows, and let
    the operator configure EACH selected model independently (Observer ID, Context Window,
    Fresh-Chat Reset %, per-agent Proxy, Required, and 4-tier Laya routing) before adding.
    """

    def __init__(
        self,
        parent: tk.Misc,
        *,
        vault: CredentialStore,
        existing_observer_ids: Sequence[str],
        get_proxy_config: Optional[Callable[[], Any]] = None,
        theme_manager: Any = None,
    ) -> None:
        super().__init__(parent)
        self.title("Add / Import Observer Models from API (Per-Model Settings & Context Windows)")
        self._vault = vault
        self._existing_ids = list(existing_observer_ids)
        self._get_proxy_config = get_proxy_config
        self._theme = theme_manager
        if theme_manager is not None:
            theme_manager.style_toplevel(self)
        self.grab_set()

        self.result: List[Dict[str, Any]] = []
        self._all_models: List[Dict[str, Any]] = []
        self._checked_ids: set[str] = set()
        self._model_configs: Dict[str, Dict[str, Any]] = {}
        self._active_model_id: Optional[str] = None
        self._loading_editor: bool = False
        self._fetching = False

        preset_labels = [p.label for p in PROVIDER_PRESETS]
        self.var_preset = tk.StringVar(value=preset_labels[1] if len(preset_labels) > 1 else preset_labels[0])
        self.var_provider_type = tk.StringVar(value="openai_compatible")
        self.var_base_url = tk.StringVar(value="https://integrate.api.nvidia.com/v1")
        self.var_vault_id = tk.StringVar(value="provider-nvidia")
        self.var_api_key = tk.StringVar(value="")
        self.var_show_key = tk.BooleanVar(value=False)
        self.var_use_proxy = tk.BooleanVar(value=True)  # Default proxy for Fetch & newly fetched models
        self.var_prefix = tk.StringVar(value="nv")
        self.var_search = tk.StringVar(value="")
        self.var_manual_model = tk.StringVar(value="")

        # Per-model editor variables (bound to whichever model row is currently highlighted)
        self.var_active_model_label = tk.StringVar(
            value="Select any model row above to configure its individual Observer ID, Context, Reset %, Proxy, and Laya Tiers."
        )
        self.var_sel_obs_id = tk.StringVar(value="")
        self.var_sel_ctx = tk.StringVar(value="")
        self.var_sel_reset_pct = tk.StringVar(value="80")
        self.var_sel_required = tk.BooleanVar(value=True)
        self.var_sel_use_proxy = tk.BooleanVar(value=True)
        self.var_sel_laya_tiers: Dict[str, tk.BooleanVar] = {
            tier: tk.BooleanVar(value=True) for tier in VALID_LAYA_TIERS
        }
        self.var_status = tk.StringVar(
            value="Choose a preset or enter any API Base URL + API Key, then click 'Save Key & Fetch Models'."
        )

        body = ttk.Frame(self, style="Panel.TFrame", padding=12)
        body.pack(fill="both", expand=True)

        # 1. Provider Endpoint & Credentials
        f_ep = ttk.LabelFrame(body, text=" 1. Provider Endpoint & API Key (Stored Encrypted in LAPO Vault) ", padding=8)
        f_ep.pack(fill="x", pady=(0, 8))

        r0 = ttk.Frame(f_ep, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 4))
        ttk.Label(r0, text="Preset:", width=14).pack(side="left")
        self.combo_preset = ttk.Combobox(
            r0, textvariable=self.var_preset, values=preset_labels, state="readonly", width=36
        )
        self.combo_preset.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.combo_preset.bind("<<ComboboxSelected>>", self._on_preset_selected)
        ttk.Label(r0, text="API Type:").pack(side="left")
        self.combo_type = ttk.Combobox(
            r0,
            textvariable=self.var_provider_type,
            values=("openai_compatible", "openai", "gemini"),
            state="readonly",
            width=18,
        )
        self.combo_type.pack(side="left", padx=(4, 0))

        r1 = ttk.Frame(f_ep, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 4))
        ttk.Label(r1, text="Base URL:", width=14).pack(side="left")
        ttk.Entry(r1, textvariable=self.var_base_url).pack(side="left", fill="x", expand=True)

        r2 = ttk.Frame(f_ep, style="Panel.TFrame")
        r2.pack(fill="x", pady=(0, 4))
        ttk.Label(r2, text="Vault Key ID:", width=14).pack(side="left")
        self.combo_vault = ttk.Combobox(
            r2,
            textvariable=self.var_vault_id,
            values=self._saved_vault_key_ids(),
            width=24,
        )
        self.combo_vault.pack(side="left", padx=(0, 10))
        ttk.Label(r2, text="API Key (optional if saved):").pack(side="left")
        self.entry_api_key = ttk.Entry(r2, textvariable=self.var_api_key, show="*")
        self.entry_api_key.pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Checkbutton(r2, text="Show", variable=self.var_show_key, command=self._toggle_show_key).pack(side="left")

        r3 = ttk.Frame(f_ep, style="Panel.TFrame")
        r3.pack(fill="x")
        self.btn_fetch = ttk.Button(
            r3,
            text="Save Key & Fetch Models",
            style="Accent.TButton",
            command=self._start_fetch,
        )
        self.btn_fetch.pack(side="left", padx=(0, 10))
        ttk.Checkbutton(
            r3,
            text="Default Proxy (Fetch & newly fetched models)",
            variable=self.var_use_proxy,
        ).pack(side="left", padx=(0, 10))
        ttk.Label(r3, text="ID Prefix (opt):").pack(side="left")
        ttk.Entry(r3, textvariable=self.var_prefix, width=8).pack(side="left", padx=(4, 8))
        ttk.Label(
            r3,
            text="(Localhost always direct)",
            style="Muted.TLabel",
        ).pack(side="left")

        # 2. Fetched Models List with Live Per-Model Preview Columns
        f_mod = ttk.LabelFrame(
            body,
            text=" 2. Select Models & Inspect Each Model's Settings (Click row to edit below; Space/✓ to include) ",
            padding=8,
        )
        f_mod.pack(fill="both", expand=True, pady=(0, 8))

        m_top = ttk.Frame(f_mod, style="Panel.TFrame")
        m_top.pack(fill="x", pady=(0, 4))
        ttk.Label(m_top, text="Filter:").pack(side="left")
        self.entry_search = ttk.Entry(m_top, textvariable=self.var_search, width=26)
        self.entry_search.pack(side="left", fill="x", expand=True, padx=(4, 8))
        self.var_search.trace_add("write", lambda *_: self._refresh_model_tree())
        ttk.Button(m_top, text="Check Highlighted", command=self._check_highlighted).pack(side="left", padx=(0, 4))
        ttk.Button(m_top, text="Check Visible", command=self._check_visible).pack(side="left", padx=(0, 4))
        ttk.Button(m_top, text="Uncheck All", command=self._uncheck_all).pack(side="left")

        m_man = ttk.Frame(f_mod, style="Panel.TFrame")
        m_man.pack(fill="x", pady=(0, 6))
        ttk.Label(m_man, text="Manual Model ID (if endpoint has no /models):").pack(side="left")
        self.entry_manual_model = ttk.Entry(m_man, textvariable=self.var_manual_model, width=32)
        self.entry_manual_model.pack(side="left", fill="x", expand=True, padx=(4, 6))
        self.entry_manual_model.bind("<Return>", lambda _e: self._add_manual_model())
        ttk.Button(m_man, text="+ Add to List", command=self._add_manual_model).pack(side="left")

        wrap = ttk.Frame(f_mod, style="Panel.TFrame")
        wrap.pack(fill="both", expand=True)
        cols = ("checked", "model_id", "context", "reset_pct", "proxy", "laya_tiers", "required", "observer_id")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", height=9, selectmode="extended")
        self.tree.heading("checked", text="Add")
        self.tree.heading("model_id", text="Model ID")
        self.tree.heading("context", text="Context")
        self.tree.heading("reset_pct", text="Reset @")
        self.tree.heading("proxy", text="Proxy")
        self.tree.heading("laya_tiers", text="Laya Tiers")
        self.tree.heading("required", text="Req")
        self.tree.heading("observer_id", text="Observer ID")
        self.tree.column("checked", width=50, minwidth=46, stretch=False, anchor="center")
        self.tree.column("model_id", width=270, minwidth=140, stretch=False, anchor="w")
        self.tree.column("context", width=105, minwidth=80, stretch=False, anchor="center")
        self.tree.column("reset_pct", width=68, minwidth=58, stretch=False, anchor="center")
        self.tree.column("proxy", width=56, minwidth=48, stretch=False, anchor="center")
        self.tree.column("laya_tiers", width=135, minwidth=95, stretch=False, anchor="center")
        self.tree.column("required", width=48, minwidth=44, stretch=False, anchor="center")
        self.tree.column("observer_id", width=165, minwidth=100, stretch=False, anchor="w")
        attach_tree_scrollbars(wrap, self.tree)
        self._enhancer = TreeviewEnhancer(self.tree, theme_manager=theme_manager)
        self.tree.bind("<Button-1>", self._on_tree_click, add="+")
        self.tree.bind("<space>", self._on_tree_space)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # 3. Per-Model Settings Editor (Applies ONLY to the currently highlighted model!)
        f_opt = ttk.LabelFrame(
            body,
            text=" 3. Selected Model Settings (Per-Model — changes apply ONLY to the highlighted model above) ",
            padding=8,
        )
        f_opt.pack(fill="x", pady=(0, 8))

        ttk.Label(
            f_opt,
            textvariable=self.var_active_model_label,
            style="Accent.TLabel",
            wraplength=880,
            justify="left",
        ).pack(anchor="w", pady=(0, 6))

        o0 = ttk.Frame(f_opt, style="Panel.TFrame")
        o0.pack(fill="x", pady=(0, 4))
        ttk.Label(o0, text="Observer ID:").pack(side="left")
        self.entry_sel_obs_id = ttk.Entry(o0, textvariable=self.var_sel_obs_id, width=22)
        self.entry_sel_obs_id.pack(side="left", padx=(4, 12))
        ttk.Label(o0, text="Context (e.g. 128K, 1M):").pack(side="left")
        self.entry_sel_ctx = ttk.Entry(o0, textvariable=self.var_sel_ctx, width=11)
        self.entry_sel_ctx.pack(side="left", padx=(4, 12))
        ttk.Label(o0, text="Reset @ (%):").pack(side="left")
        self.entry_sel_reset = ttk.Entry(o0, textvariable=self.var_sel_reset_pct, width=5)
        self.entry_sel_reset.pack(side="left", padx=(4, 12))
        self.chk_sel_proxy = ttk.Checkbutton(o0, text="Use LAPO Proxy", variable=self.var_sel_use_proxy)
        self.chk_sel_proxy.pack(side="left", padx=(0, 12))
        self.chk_sel_req = ttk.Checkbutton(o0, text="Required", variable=self.var_sel_required)
        self.chk_sel_req.pack(side="left")

        o1 = ttk.Frame(f_opt, style="Panel.TFrame")
        o1.pack(fill="x", pady=(0, 4))
        ttk.Label(o1, text="Laya Complexity Tiers for THIS model:").pack(side="left", padx=(0, 8))
        self._sel_tier_checks: List[ttk.Checkbutton] = []
        for tier, label in (
            ("SIMPLE", "Simple"),
            ("NORMAL", "Normal"),
            ("COMPLEX", "Complex"),
            ("CRITICAL", "Critical"),
        ):
            chk = ttk.Checkbutton(o1, text=label, variable=self.var_sel_laya_tiers[tier])
            chk.pack(side="left", padx=(0, 10))
            self._sel_tier_checks.append(chk)
        self.btn_copy_to_checked = ttk.Button(
            o1,
            text="Copy Settings to All Checked",
            command=self._copy_active_settings_to_checked,
        )
        self.btn_copy_to_checked.pack(side="right")

        # Live write-back bindings for per-model editor
        for tk_var in (
            self.var_sel_obs_id,
            self.var_sel_ctx,
            self.var_sel_reset_pct,
            self.var_sel_required,
            self.var_sel_use_proxy,
            *self.var_sel_laya_tiers.values(),
        ):
            tk_var.trace_add("write", self._on_editor_changed)

        ttk.Label(
            f_opt,
            text=(
                "Each model keeps its own independent Context Window, Fresh-Chat Reset % (no compaction summary), "
                "Proxy flag, and Laya Tiers. Editing any setting above automatically checks [✓] that model for import."
            ),
            style="Muted.TLabel",
            wraplength=880,
            justify="left",
        ).pack(anchor="w")

        # Footer
        ttk.Label(body, textvariable=self.var_status, style="Muted.TLabel", wraplength=880, justify="left").pack(
            anchor="w", pady=(0, 6)
        )
        foot = ttk.Frame(body, style="Panel.TFrame")
        foot.pack(fill="x")
        ttk.Button(foot, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        self.btn_add = ttk.Button(
            foot,
            text="Add Checked Observers (0)",
            style="Accent.TButton",
            command=self._on_add_checked,
        )
        self.btn_add.pack(side="right")

        self._set_editor_enabled(False)
        self.bind("<Escape>", lambda _e: self.destroy())
        _center_modal(self, parent, min_w=960, min_h=670)

    def _saved_vault_key_ids(self) -> List[str]:
        try:
            recs = self._vault.list_records("provider_api_keys", include_revoked=False)
            return [str(r["key_id"]) for r in recs]
        except Exception:
            return []

    def _toggle_show_key(self) -> None:
        self.entry_api_key.configure(show="" if self.var_show_key.get() else "*")

    def _on_preset_selected(self, _event: object = None) -> None:
        preset = PROVIDER_PRESETS_BY_LABEL.get(self.var_preset.get())
        if preset is None:
            return
        self.var_provider_type.set(preset.provider_type)
        if preset.base_url:
            self.var_base_url.set(preset.base_url)
        self.var_vault_id.set(preset.default_vault_key_id)
        self.var_prefix.set(preset.default_id_prefix)
        self.var_use_proxy.set(bool(preset.requires_api_key))

    def _resolve_or_save_key(self) -> Tuple[str, str, str]:
        """Validate endpoint, save pasted API key to Vault (if provided), and return `(norm_url, vault_key_id, raw_key)`."""
        ptype = self.var_provider_type.get().strip() or "openai_compatible"
        norm_url = normalize_provider_base_url(self.var_base_url.get(), ptype)
        self.var_base_url.set(norm_url)
        kid = _normalize_vault_key_id(self.var_vault_id.get())
        if not kid:
            raise ValueError("Enter a Vault Key ID (e.g. provider-nvidia, provider-openrouter, provider-9router).")
        self.var_vault_id.set(kid)

        pasted = self.var_api_key.get().strip()
        if pasted:
            self._vault.set_secret(
                "provider_api_keys",
                kid,
                pasted,
                metadata={"base_url": norm_url, "provider_type": ptype},
            )
            self.var_api_key.set("")
            self.combo_vault.configure(values=self._saved_vault_key_ids())
            return norm_url, kid, pasted

        stored = self._vault.get_secret("provider_api_keys", kid)
        if stored:
            return norm_url, kid, stored

        # Local/LAN routers (e.g. 9Router, Ollama, LM Studio) may not require an API key
        from lapo.config import is_private_network_url

        if is_private_network_url(norm_url):
            self._vault.set_secret(
                "provider_api_keys",
                kid,
                "local-no-key",
                metadata={"base_url": norm_url, "provider_type": ptype},
            )
            self.combo_vault.configure(values=self._saved_vault_key_ids())
            return norm_url, kid, "local-no-key"

        raise ValueError(
            f"Vault key '{kid}' has no saved API key yet. Paste your API key once and click 'Save Key & Fetch Models'."
        )

    def _start_fetch(self) -> None:
        if self._fetching:
            return
        try:
            norm_url, kid, raw_key = self._resolve_or_save_key()
        except Exception as err:
            messagebox.showerror("Endpoint / Key Error", str(err), parent=self)
            return

        ptype = self.var_provider_type.get().strip() or "openai_compatible"
        use_proxy = bool(self.var_use_proxy.get())
        proxy_cfg = self._get_proxy_config() if self._get_proxy_config is not None else None
        self._fetching = True
        self.btn_fetch.configure(state="disabled")
        self.var_status.set(f"Fetching models from {norm_url}/models (Vault key: {kid}, Proxy: {'ON' if use_proxy else 'OFF'})...")

        def _worker() -> None:
            try:
                models = fetch_provider_models(
                    provider_type=ptype,
                    base_url=norm_url,
                    api_key=raw_key,
                    runtime_config=proxy_cfg,
                    use_proxy=use_proxy,
                )
                err_msg = ""
            except Exception as exc:
                models = []
                err_msg = str(exc)

            def _done() -> None:
                if not self.winfo_exists():
                    return
                self._fetching = False
                self.btn_fetch.configure(state="normal")
                if err_msg:
                    self.var_status.set(f"Fetch failed: {err_msg}")
                    messagebox.showerror("Fetch Models Failed", err_msg, parent=self)
                    return
                self._all_models = models
                self._checked_ids.clear()
                self._model_configs.clear()
                self._active_model_id = None
                self._init_default_model_configs(models)
                self._refresh_model_tree()
                api_ctx = sum(1 for m in models if m.get("context_source") == "api")
                inf_ctx = sum(1 for m in models if m.get("context_source") == "inferred")
                self.var_status.set(
                    f"Fetched {len(models)} model(s) from {norm_url} "
                    f"(Context detected: {api_ctx} API, {inf_ctx} estimated). "
                    "Click any row to customize its individual Context, Proxy, Reset %, and Laya Tiers."
                )

            try:
                self.after(0, _done)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name="lapo-fetch-models").start()

    def _set_editor_enabled(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for w in (
            self.entry_sel_obs_id,
            self.entry_sel_ctx,
            self.entry_sel_reset,
            self.chk_sel_proxy,
            self.chk_sel_req,
            self.btn_copy_to_checked,
            *self._sel_tier_checks,
        ):
            w.configure(state=state)

    def _ensure_model_config(
        self,
        model_info: Dict[str, Any],
        *,
        used_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        mid = str(model_info["id"])
        existing = self._model_configs.get(mid)
        if existing is not None:
            return existing
        taken = list(used_ids) if used_ids is not None else (
            list(self._existing_ids) + [str(c.get("observer_id") or "") for c in self._model_configs.values()]
        )
        obs_id = make_unique_observer_id(mid, prefix=self.var_prefix.get().strip(), existing_ids=taken)
        if used_ids is not None:
            used_ids.append(obs_id)
        ctx_len = int(model_info.get("context_length") or 0)
        ctx_src = str(model_info.get("context_source") or "unknown")
        cfg = {
            "model_id": mid,
            "observer_id": obs_id,
            "detected_context": ctx_len,
            "context_source": ctx_src,
            "context_text": str(ctx_len) if ctx_len > 0 else "",
            "reset_pct_text": "80",
            "use_proxy": bool(self.var_use_proxy.get()),
            "required": True,
            "laya_tiers": list(VALID_LAYA_TIERS),
        }
        self._model_configs[mid] = cfg
        return cfg

    def _init_default_model_configs(self, models: Sequence[Dict[str, Any]]) -> None:
        used_ids = list(self._existing_ids)
        for m in models:
            self._ensure_model_config(m, used_ids=used_ids)

    def _add_manual_model(self) -> None:
        mid = self.var_manual_model.get().strip()
        if not mid:
            return
        self.var_manual_model.set("")
        if not any(str(m.get("id")) == mid for m in self._all_models):
            inferred = infer_known_context_window(mid)
            info = {
                "id": mid,
                "name": mid,
                "owned_by": "manual",
                "context_length": inferred,
                "context_source": "inferred" if inferred > 0 else "unknown",
            }
            self._all_models.insert(0, info)
            self._ensure_model_config(info)
        self._checked_ids.add(mid)
        self._refresh_model_tree()
        if self.tree.exists(mid):
            self.tree.selection_set(mid)
            self.tree.focus(mid)
            self.tree.see(mid)
            self._load_model_into_editor(mid)

    def _format_row_values(self, mid: str) -> Tuple[str, ...]:
        cfg = self._model_configs.get(mid)
        if cfg is None:
            info = next((m for m in self._all_models if str(m.get("id")) == mid), {"id": mid})
            cfg = self._ensure_model_config(info)
        mark = "[✓]" if mid in self._checked_ids else "[ ]"
        ctx_txt = str(cfg.get("context_text") or "").strip()
        det_len = int(cfg.get("detected_context") or 0)
        det_src = str(cfg.get("context_source") or "unknown")
        try:
            parsed_ctx = parse_context_window_input(ctx_txt) if ctx_txt else None
        except ValueError:
            parsed_ctx = None
        if parsed_ctx is not None:
            if parsed_ctx == det_len and det_src in ("api", "inferred"):
                tag = "API" if det_src == "api" else "Est"
                ctx_lbl = f"{format_context_window(parsed_ctx, source=det_src)} ({tag})"
            else:
                ctx_lbl = f"{format_context_window(parsed_ctx)} (Custom)"
        elif ctx_txt:
            ctx_lbl = f"{ctx_txt} (!)"
        else:
            ctx_lbl = "Auto"
        rst_txt = str(cfg.get("reset_pct_text") or "80").strip().rstrip("%")
        rst_lbl = f"{rst_txt}%" if rst_txt else "80%"
        proxy_lbl = "Yes" if cfg.get("use_proxy") else "No"
        tiers_lbl = format_laya_tiers(cfg.get("laya_tiers") or []) if cfg.get("laya_tiers") else "None (!)"
        req_lbl = "Yes" if cfg.get("required", True) else "No"
        obs_id = str(cfg.get("observer_id") or "")
        return (mark, mid, ctx_lbl, rst_lbl, proxy_lbl, tiers_lbl, req_lbl, obs_id)

    def _refresh_single_row(self, mid: str) -> None:
        if self.tree.exists(mid):
            self.tree.item(mid, values=self._format_row_values(mid))

    def _load_model_into_editor(self, mid: Optional[str]) -> None:
        self._active_model_id = mid
        self._loading_editor = True
        try:
            if not mid or mid not in self._model_configs:
                self.var_active_model_label.set(
                    "Select any model row above to configure its individual Observer ID, Context, Reset %, Proxy, and Laya Tiers."
                )
                self.var_sel_obs_id.set("")
                self.var_sel_ctx.set("")
                self.var_sel_reset_pct.set("80")
                self.var_sel_use_proxy.set(bool(self.var_use_proxy.get()))
                self.var_sel_required.set(True)
                for tier in VALID_LAYA_TIERS:
                    self.var_sel_laya_tiers[tier].set(True)
                self._set_editor_enabled(False)
                return
            cfg = self._model_configs[mid]
            det_len = int(cfg.get("detected_context") or 0)
            det_src = str(cfg.get("context_source") or "unknown")
            src_name = {"api": "API", "inferred": "Estimated", "unknown": "Auto"}.get(det_src, "Auto")
            det_str = f"{format_context_window(det_len, source=det_src)} ({src_name})" if det_len > 0 else "Auto"
            self.var_active_model_label.set(f"Editing: {mid}   |   Detected Context: {det_str}")
            self.var_sel_obs_id.set(str(cfg.get("observer_id") or ""))
            self.var_sel_ctx.set(str(cfg.get("context_text") or ""))
            self.var_sel_reset_pct.set(str(cfg.get("reset_pct_text") or "80"))
            self.var_sel_use_proxy.set(bool(cfg.get("use_proxy", False)))
            self.var_sel_required.set(bool(cfg.get("required", True)))
            chosen = set(cfg.get("laya_tiers") or [])
            for tier in VALID_LAYA_TIERS:
                self.var_sel_laya_tiers[tier].set(tier in chosen)
            self._set_editor_enabled(True)
        finally:
            self._loading_editor = False

    def _on_editor_changed(self, *_args: object) -> None:
        if self._loading_editor or not self._active_model_id:
            return
        mid = self._active_model_id
        cfg = self._model_configs.get(mid)
        if cfg is None:
            return
        cfg["observer_id"] = self.var_sel_obs_id.get().strip()
        cfg["context_text"] = self.var_sel_ctx.get().strip()
        cfg["reset_pct_text"] = self.var_sel_reset_pct.get().strip()
        cfg["use_proxy"] = bool(self.var_sel_use_proxy.get())
        cfg["required"] = bool(self.var_sel_required.get())
        cfg["laya_tiers"] = [t for t in VALID_LAYA_TIERS if self.var_sel_laya_tiers[t].get()]
        # Customizing a model automatically checks it for import so changes aren't silently dropped
        if mid not in self._checked_ids:
            self._checked_ids.add(mid)
            self._update_add_button()
        self._refresh_single_row(mid)

    def _copy_active_settings_to_checked(self) -> None:
        if not self._active_model_id or self._active_model_id not in self._model_configs:
            return
        if not self._checked_ids:
            return
        src = self._model_configs[self._active_model_id]
        for mid in self._checked_ids:
            dst = self._model_configs.get(mid)
            if dst is None:
                continue
            dst["reset_pct_text"] = str(src.get("reset_pct_text") or "80")
            dst["use_proxy"] = bool(src.get("use_proxy", False))
            dst["required"] = bool(src.get("required", True))
            dst["laya_tiers"] = list(src.get("laya_tiers") or list(VALID_LAYA_TIERS))
            self._refresh_single_row(mid)
        self.var_status.set(
            f"Copied Reset %, Proxy, Required, and Laya Tiers from '{self._active_model_id}' to {len(self._checked_ids)} checked model(s)."
        )

    def _on_tree_select(self, _event: object = None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        focused = self.tree.focus()
        target = focused if (focused and focused in sel) else str(sel[0])
        self._load_model_into_editor(target)

    def _filtered_models(self) -> List[Dict[str, Any]]:
        q = self.var_search.get().strip().lower()
        if not q:
            return list(self._all_models)
        terms = [t for t in q.split() if t]
        out: List[Dict[str, Any]] = []
        for m in self._all_models:
            hay = f"{m.get('id', '')} {m.get('name', '')} {m.get('owned_by', '')}".lower()
            if all(t in hay for t in terms):
                out.append(m)
        return out

    def _refresh_model_tree(self) -> None:
        prev_active = self._active_model_id
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        visible_ids: List[str] = []
        for m in self._filtered_models():
            mid = str(m["id"])
            self._ensure_model_config(m)
            self.tree.insert("", "end", iid=mid, values=self._format_row_values(mid))
            visible_ids.append(mid)
        self._enhancer.reapply_zebra_tags()
        self._update_add_button()
        if prev_active and self.tree.exists(prev_active):
            self.tree.selection_set(prev_active)
            self.tree.focus(prev_active)
            self._load_model_into_editor(prev_active)
        elif visible_ids:
            self.tree.selection_set(visible_ids[0])
            self.tree.focus(visible_ids[0])
            self._load_model_into_editor(visible_ids[0])
        else:
            self._load_model_into_editor(None)

    def _update_add_button(self) -> None:
        self.btn_add.configure(text=f"Add Checked Observers ({len(self._checked_ids)})")

    def _toggle_model_ids(self, model_ids: Sequence[str], *, force_check: Optional[bool] = None) -> None:
        for mid in model_ids:
            if force_check is True:
                self._checked_ids.add(mid)
            elif force_check is False:
                self._checked_ids.discard(mid)
            else:
                if mid in self._checked_ids:
                    self._checked_ids.remove(mid)
                else:
                    self._checked_ids.add(mid)
            self._refresh_single_row(mid)
        self._update_add_button()

    def _on_tree_click(self, event: tk.Event) -> None:
        region = self.tree.identify_region(event.x, event.y)
        if region != "cell":
            return
        col = self.tree.identify_column(event.x)
        row = self.tree.identify_row(event.y)
        if row and col == "#1":
            self._toggle_model_ids([row])

    def _on_tree_double_click(self, event: tk.Event) -> None:
        region = self.tree.identify_region(event.x, event.y)
        if region == "separator":
            return
        row = self.tree.identify_row(event.y)
        if row:
            self._toggle_model_ids([row])

    def _on_tree_space(self, _event: tk.Event) -> str:
        sel = list(self.tree.selection())
        if sel:
            self._toggle_model_ids(sel)
        return "break"

    def _check_highlighted(self) -> None:
        sel = list(self.tree.selection())
        if sel:
            self._toggle_model_ids(sel, force_check=True)

    def _check_visible(self) -> None:
        visible = list(self.tree.get_children())
        if visible:
            self._toggle_model_ids(visible, force_check=True)

    def _uncheck_all(self) -> None:
        self._checked_ids.clear()
        self._refresh_model_tree()

    def _on_add_checked(self) -> None:
        if not self._checked_ids:
            messagebox.showinfo(
                "No Models Checked",
                "Check at least one model (click the Add column, double-click a row, press Space, or edit its settings below).",
                parent=self,
            )
            return
        try:
            norm_url, kid, _raw_key = self._resolve_or_save_key()
        except Exception as err:
            messagebox.showerror("Endpoint / Key Error", str(err), parent=self)
            return

        ptype = self.var_provider_type.get().strip() or "openai_compatible"
        used_ids = {x.strip().lower() for x in self._existing_ids if str(x).strip()}
        created: List[Dict[str, Any]] = []

        for mid in sorted(self._checked_ids, key=lambda x: x.lower()):
            cfg = self._model_configs.get(mid)
            if cfg is None:
                info = next((m for m in self._all_models if str(m.get("id")) == mid), {"id": mid})
                cfg = self._ensure_model_config(info)

            raw_obs_id = _normalize_observer_key(str(cfg.get("observer_id") or ""))
            if not raw_obs_id:
                raw_obs_id = make_unique_observer_id(mid, prefix=self.var_prefix.get().strip(), existing_ids=list(used_ids))
            if raw_obs_id in used_ids:
                messagebox.showerror(
                    "Duplicate Observer ID",
                    f"Observer ID '{raw_obs_id}' (for model '{mid}') is already in use. Select that row and change its Observer ID.",
                    parent=self,
                )
                return
            used_ids.add(raw_obs_id)

            try:
                ctx_text = str(cfg.get("context_text") or "").strip()
                effective_ctx = parse_context_window_input(ctx_text) if ctx_text else None
                reset_pct = _parse_reset_pct_input(cfg.get("reset_pct_text") or "80")
            except Exception as err:
                messagebox.showerror("Invalid Model Settings", f"Model '{mid}': {err}", parent=self)
                return

            tiers = list(cfg.get("laya_tiers") or [])
            if not tiers:
                messagebox.showerror(
                    "Laya Tier Required",
                    f"Model '{mid}' has no Laya Complexity Tier selected. Select at least one tier (Simple/Normal/Complex/Critical).",
                    parent=self,
                )
                return

            use_proxy = bool(cfg.get("use_proxy", False))
            required = bool(cfg.get("required", True))
            try:
                ObserverProviderConfig.from_dict(
                    raw_obs_id,
                    {
                        "enabled": True,
                        "provider_type": ptype,
                        "model": mid,
                        "credential_key_id": kid,
                        "base_url": norm_url,
                        "context_window": effective_ctx,
                        "reset_threshold_pct": reset_pct,
                        "use_proxy": use_proxy,
                        "laya_tiers": tiers,
                    },
                )
            except Exception as err:
                messagebox.showerror("Invalid Model Config", f"Model '{mid}': {err}", parent=self)
                return

            created.append(
                {
                    "id": raw_obs_id,
                    "required": required,
                    "runner_enabled": True,
                    "provider_type": ptype,
                    "model": mid,
                    "credential_key_id": kid,
                    "base_url": norm_url,
                    "context_window": effective_ctx,
                    "reset_threshold_pct": reset_pct,
                    "use_proxy": use_proxy,
                    "laya_tiers": list(tiers),
                }
            )

        self.result = created
        self.destroy()


# ----------------------------------------------------------------------
# Single Observer Add / Edit Dialog (with Inline Key Save, Fetch & Context)
# ----------------------------------------------------------------------
class _ObserverEditorDialog(tk.Toplevel):
    """Modal dialog to add or edit a single observer entry (MCP-only or Internal API Runner)."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        initial: Optional[Dict[str, Any]] = None,
        editing: bool = False,
        vault: Optional[CredentialStore] = None,
        get_proxy_config: Optional[Callable[[], Any]] = None,
        theme_manager: Any = None,
    ) -> None:
        super().__init__(parent)
        self.title("Edit Observer" if editing else "Add Single Observer")
        self._vault = vault
        self._get_proxy_config = get_proxy_config
        self._editing = bool(editing)
        self._fetched_map: Dict[str, Dict[str, Any]] = {}
        self._display_to_model_id: Dict[str, str] = {}
        self._fetching = False
        if theme_manager is not None:
            theme_manager.style_toplevel(self)
        self.grab_set()
        self.result: Optional[Dict[str, Any]] = None

        src = dict(initial or {})
        self.var_id = tk.StringVar(value=str(src.get("id") or ""))
        self.var_required = tk.BooleanVar(value=bool(src.get("required", True)))
        self.var_runner_enabled = tk.BooleanVar(value=bool(src.get("runner_enabled", not editing)))
        self.var_preset = tk.StringVar(value=PROVIDER_PRESETS[0].label)
        self.var_provider_type = tk.StringVar(value=str(src.get("provider_type") or "openai_compatible"))
        self.var_model = tk.StringVar(value=str(src.get("model") or ""))
        self.var_vault_id = tk.StringVar(value=str(src.get("credential_key_id") or ""))
        self.var_api_key = tk.StringVar(value="")
        self.var_show_key = tk.BooleanVar(value=False)
        self.var_base_url = tk.StringVar(value=str(src.get("base_url") or ""))
        raw_ctx = src.get("context_window")
        self.var_context_window = tk.StringVar(value=str(raw_ctx) if raw_ctx else "")
        raw_reset = float(src.get("reset_threshold_pct", 0.80) or 0.80)
        reset_display = int(round(raw_reset * 100)) if raw_reset <= 1.0 else int(round(raw_reset))
        self.var_reset_pct = tk.StringVar(value=str(reset_display))
        self.var_use_proxy = tk.BooleanVar(value=bool(src.get("use_proxy", False)))
        try:
            init_tiers = normalize_laya_tiers(src.get("laya_tiers"))
        except Exception:
            init_tiers = VALID_LAYA_TIERS
        self.var_laya_tiers: Dict[str, tk.BooleanVar] = {
            tier: tk.BooleanVar(value=(tier in init_tiers)) for tier in VALID_LAYA_TIERS
        }
        self._tier_checks: List[ttk.Checkbutton] = []
        self.var_fetch_status = tk.StringVar(value="")

        body = ttk.Frame(self, style="Panel.TFrame", padding=12)
        body.pack(fill="both", expand=True)

        r0 = ttk.Frame(body, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 6))
        ttk.Label(r0, text="Observer ID (e.g. gpt, gemini, nv_llama70b):", width=38).pack(side="left")
        self.entry_id = ttk.Entry(r0, textvariable=self.var_id, width=26)
        self.entry_id.pack(side="left", fill="x", expand=True)
        if editing:
            self.entry_id.configure(state="disabled")

        r1 = ttk.Frame(body, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 4))
        ttk.Checkbutton(
            r1,
            text="Required for Independent-First Review Stage",
            variable=self.var_required,
        ).pack(side="left")

        r2 = ttk.Frame(body, style="Panel.TFrame")
        r2.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(
            r2,
            text="Enable in Internal API Runner (uncheck for external MCP-only observer)",
            variable=self.var_runner_enabled,
            command=self._refresh_runner_fields,
        ).pack(side="left")

        self._runner_box = ttk.LabelFrame(body, text=" Internal API Runner, Credentials & Context Budget ", padding=8)
        self._runner_box.pack(fill="x", pady=(0, 8))

        rr0 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr0.pack(fill="x", pady=(0, 4))
        ttk.Label(rr0, text="Quick Preset:", width=18).pack(side="left")
        self.combo_preset = ttk.Combobox(
            rr0,
            textvariable=self.var_preset,
            values=[p.label for p in PROVIDER_PRESETS],
            state="readonly",
            width=34,
        )
        self.combo_preset.pack(side="left", fill="x", expand=True, padx=(4, 0))
        self.combo_preset.bind("<<ComboboxSelected>>", self._on_preset_selected)

        rr1 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr1.pack(fill="x", pady=(0, 4))
        ttk.Label(rr1, text="Provider Type:", width=18).pack(side="left")
        self.combo_provider = ttk.Combobox(
            rr1,
            textvariable=self.var_provider_type,
            values=("openai_compatible", "openai", "gemini"),
            state="readonly",
            width=22,
        )
        self.combo_provider.pack(side="left", padx=(4, 0))

        rr4 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr4.pack(fill="x", pady=(0, 4))
        ttk.Label(rr4, text="Base URL:", width=18).pack(side="left")
        self.entry_url = ttk.Entry(rr4, textvariable=self.var_base_url, width=38)
        self.entry_url.pack(side="left", fill="x", expand=True, padx=(4, 0))

        rr3 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr3.pack(fill="x", pady=(0, 4))
        ttk.Label(rr3, text="Vault Key ID:", width=18).pack(side="left")
        self.combo_vault = ttk.Combobox(
            rr3,
            textvariable=self.var_vault_id,
            values=self._saved_vault_key_ids(),
            width=30,
        )
        self.combo_vault.pack(side="left", fill="x", expand=True, padx=(4, 0))

        rr3b = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr3b.pack(fill="x", pady=(0, 4))
        ttk.Label(rr3b, text="API Key (optional):", width=18).pack(side="left")
        self.entry_api_key = ttk.Entry(rr3b, textvariable=self.var_api_key, show="*")
        self.entry_api_key.pack(side="left", fill="x", expand=True, padx=(4, 6))
        self.chk_show_key = ttk.Checkbutton(
            rr3b, text="Show", variable=self.var_show_key, command=self._toggle_show_key
        )
        self.chk_show_key.pack(side="left")

        rr2 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr2.pack(fill="x", pady=(0, 4))
        ttk.Label(rr2, text="Model Name:", width=18).pack(side="left")
        self.combo_model = ttk.Combobox(rr2, textvariable=self.var_model, width=30)
        self.combo_model.pack(side="left", fill="x", expand=True, padx=(4, 6))
        self.combo_model.bind("<<ComboboxSelected>>", self._on_model_picked)
        self.btn_fetch_models = ttk.Button(rr2, text="Fetch Models", command=self._fetch_models_inline)
        self.btn_fetch_models.pack(side="left")

        rr5 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr5.pack(fill="x", pady=(0, 4))
        ttk.Label(rr5, text="Context Window:", width=18).pack(side="left")
        self.entry_ctx = ttk.Entry(rr5, textvariable=self.var_context_window, width=12)
        self.entry_ctx.pack(side="left", padx=(4, 6))
        ttk.Label(rr5, text="(e.g. 128K, 1M, blank=Auto)", style="Muted.TLabel").pack(side="left", padx=(0, 12))
        ttk.Label(rr5, text="Reset @ (%):").pack(side="left")
        self.entry_reset = ttk.Entry(rr5, textvariable=self.var_reset_pct, width=5)
        self.entry_reset.pack(side="left", padx=(4, 12))
        self.chk_use_proxy = ttk.Checkbutton(
            rr5,
            text="Use LAPO Proxy",
            variable=self.var_use_proxy,
        )
        self.chk_use_proxy.pack(side="left")

        rr6 = ttk.Frame(self._runner_box, style="Panel.TFrame")
        rr6.pack(fill="x", pady=(0, 4))
        ttk.Label(rr6, text="Laya Tiers:", width=18).pack(side="left")
        for tier, label in (
            ("SIMPLE", "Simple"),
            ("NORMAL", "Normal"),
            ("COMPLEX", "Complex"),
            ("CRITICAL", "Critical"),
        ):
            chk = ttk.Checkbutton(rr6, text=label, variable=self.var_laya_tiers[tier])
            chk.pack(side="left", padx=(4, 8))
            self._tier_checks.append(chk)

        ttk.Label(
            self._runner_box,
            textvariable=self.var_fetch_status,
            style="Muted.TLabel",
            wraplength=580,
            justify="left",
        ).pack(anchor="w")

        btns = ttk.Frame(body, style="Panel.TFrame")
        btns.pack(fill="x")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Save Observer", style="Accent.TButton", command=self._on_ok).pack(side="right")

        self._refresh_runner_fields()
        self.bind("<Escape>", lambda _e: self.destroy())
        _center_modal(self, parent, min_w=640, min_h=400)

    def _saved_vault_key_ids(self) -> List[str]:
        if self._vault is None:
            return []
        try:
            return [str(r["key_id"]) for r in self._vault.list_records("provider_api_keys", include_revoked=False)]
        except Exception:
            return []

    def _toggle_show_key(self) -> None:
        self.entry_api_key.configure(show="" if self.var_show_key.get() else "*")

    def _on_preset_selected(self, _event: object = None) -> None:
        preset = PROVIDER_PRESETS_BY_LABEL.get(self.var_preset.get())
        if preset is None:
            return
        self.var_provider_type.set(preset.provider_type)
        if preset.base_url:
            self.var_base_url.set(preset.base_url)
        if not self.var_vault_id.get().strip():
            self.var_vault_id.set(preset.default_vault_key_id)
        self.var_use_proxy.set(bool(preset.requires_api_key))

    def _resolve_raw_model_id(self, raw_value: str) -> str:
        text = str(raw_value or "").strip()
        if text in self._display_to_model_id:
            return self._display_to_model_id[text]
        # Strip trailing " (128K)" / " (~128K)" / " (Auto)" display suffix if still present
        if text.endswith(")") and " (" in text:
            head, tail = text.rsplit(" (", 1)
            candidate = head.strip()
            if candidate in self._fetched_map:
                return candidate
            tag = tail[:-1].strip().lower()
            if tag == "auto" or tag.startswith("~") or tag.endswith(("k", "m")):
                return candidate
        return text

    def _on_model_picked(self, _event: object = None) -> None:
        raw_val = self.var_model.get().strip()
        mid = self._resolve_raw_model_id(raw_val)
        if mid != raw_val:
            self.var_model.set(mid)
        info = self._fetched_map.get(mid)
        if info:
            ctx = int(info.get("context_length") or 0)
            if ctx > 0:
                self.var_context_window.set(str(ctx))
        elif not self.var_context_window.get().strip():
            inferred = infer_known_context_window(mid)
            if inferred > 0:
                self.var_context_window.set(str(inferred))
        if not self._editing and not self.var_id.get().strip() and mid:
            self.var_id.set(make_unique_observer_id(mid))

    def _refresh_runner_fields(self) -> None:
        enabled = bool(self.var_runner_enabled.get())
        ro_state = "readonly" if enabled else "disabled"
        norm_state = "normal" if enabled else "disabled"
        self.combo_preset.configure(state=ro_state)
        self.combo_provider.configure(state=ro_state)
        for w in (
            self.combo_model,
            self.combo_vault,
            self.entry_api_key,
            self.chk_show_key,
            self.entry_url,
            self.entry_ctx,
            self.entry_reset,
            self.chk_use_proxy,
            self.btn_fetch_models,
            *self._tier_checks,
        ):
            w.configure(state=norm_state)

    def _fetch_models_inline(self) -> None:
        if self._fetching:
            return
        ptype = self.var_provider_type.get().strip() or "openai_compatible"
        try:
            norm_url = normalize_provider_base_url(self.var_base_url.get(), ptype)
            self.var_base_url.set(norm_url)
        except Exception as err:
            messagebox.showerror("Invalid Base URL", str(err), parent=self)
            return

        kid = _normalize_vault_key_id(self.var_vault_id.get())
        pasted = self.var_api_key.get().strip()
        raw_key = pasted
        if not raw_key and kid and self._vault is not None:
            raw_key = self._vault.get_secret("provider_api_keys", kid) or ""

        if pasted and kid and self._vault is not None:
            try:
                self._vault.set_secret(
                    "provider_api_keys",
                    kid,
                    pasted,
                    metadata={"base_url": norm_url, "provider_type": ptype},
                )
                self.var_api_key.set("")
                self.combo_vault.configure(values=self._saved_vault_key_ids())
            except Exception as err:
                messagebox.showerror("Vault Save Error", str(err), parent=self)
                return

        proxy_cfg = self._get_proxy_config() if self._get_proxy_config is not None else None
        use_proxy = bool(self.var_use_proxy.get())
        self._fetching = True
        self.btn_fetch_models.configure(state="disabled")
        self.var_fetch_status.set(f"Fetching models from {norm_url}/models (Proxy: {'ON' if use_proxy else 'OFF'})...")

        def _worker() -> None:
            try:
                models = fetch_provider_models(
                    provider_type=ptype,
                    base_url=norm_url,
                    api_key=raw_key,
                    runtime_config=proxy_cfg,
                    use_proxy=use_proxy,
                )
                err_msg = ""
            except Exception as exc:
                models = []
                err_msg = str(exc)

            def _done() -> None:
                if not self.winfo_exists():
                    return
                self._fetching = False
                self.btn_fetch_models.configure(state="normal")
                if err_msg:
                    self.var_fetch_status.set(f"Fetch failed: {err_msg}")
                    messagebox.showerror("Fetch Models Failed", err_msg, parent=self)
                    return
                self._fetched_map = {str(m["id"]): m for m in models}
                self._display_to_model_id = {}
                display_values: List[str] = []
                for m in models:
                    mid = str(m["id"])
                    ctx_len = int(m.get("context_length") or 0)
                    ctx_src = str(m.get("context_source") or "unknown")
                    ctx_lbl = format_context_window(ctx_len, source=ctx_src)
                    label = f"{mid} ({ctx_lbl})"
                    self._display_to_model_id[label] = mid
                    display_values.append(label)
                self.combo_model.configure(values=display_values)
                if display_values and not self.var_model.get().strip():
                    self.var_model.set(display_values[0])
                    self._on_model_picked()
                self.var_fetch_status.set(
                    f"Loaded {len(display_values)} model(s) with Context Windows. Select one from the dropdown."
                )

            try:
                self.after(0, _done)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name="lapo-fetch-single-model").start()

    def _on_ok(self) -> None:
        runner_enabled = bool(self.var_runner_enabled.get())
        provider_type = self.var_provider_type.get().strip() or "openai_compatible"
        model = self._resolve_raw_model_id(self.var_model.get())
        vault_id = _normalize_vault_key_id(self.var_vault_id.get())
        raw_api_key = self.var_api_key.get().strip()
        base_url = self.var_base_url.get().strip()

        obs_id = _normalize_observer_key(self.var_id.get())
        if not obs_id and model:
            obs_id = make_unique_observer_id(model)
            self.var_id.set(obs_id)
        if not obs_id:
            messagebox.showerror(
                "Invalid Observer ID",
                "Enter a valid observer identifier (letters, digits, '_', '-', '.').",
                parent=self,
            )
            return

        ctx_window: Optional[int] = None
        reset_pct: float = 0.80

        if runner_enabled:
            if not model:
                messagebox.showerror("Model Required", "Enter or fetch a Model Name.", parent=self)
                return
            try:
                base_url = normalize_provider_base_url(base_url, provider_type)
                ctx_window = parse_context_window_input(self.var_context_window.get())
                reset_pct = _parse_reset_pct_input(self.var_reset_pct.get())
            except Exception as err:
                messagebox.showerror("Invalid Settings", str(err), parent=self)
                return

            if not vault_id:
                vault_id = f"provider-{obs_id}"
            if self._vault is not None:
                if raw_api_key:
                    try:
                        self._vault.set_secret(
                            "provider_api_keys",
                            vault_id,
                            raw_api_key,
                            metadata={"base_url": base_url, "provider_type": provider_type},
                        )
                    except Exception as err:
                        messagebox.showerror("Vault Save Error", str(err), parent=self)
                        return
                elif not self._vault.get_secret("provider_api_keys", vault_id):
                    from lapo.config import is_private_network_url

                    if is_private_network_url(base_url):
                        self._vault.set_secret(
                            "provider_api_keys",
                            vault_id,
                            "local-no-key",
                            metadata={"base_url": base_url, "provider_type": provider_type},
                        )

            use_proxy = bool(self.var_use_proxy.get())
            laya_tiers = [t for t in VALID_LAYA_TIERS if self.var_laya_tiers[t].get()]
            if not laya_tiers:
                messagebox.showerror(
                    "Laya Tier Required",
                    "Select at least one Laya Complexity Tier (Simple, Normal, Complex, or Critical).",
                    parent=self,
                )
                return
            try:
                ObserverProviderConfig.from_dict(
                    obs_id,
                    {
                        "enabled": True,
                        "provider_type": provider_type,
                        "model": model,
                        "credential_key_id": vault_id,
                        "base_url": base_url,
                        "context_window": ctx_window,
                        "reset_threshold_pct": reset_pct,
                        "use_proxy": use_proxy,
                        "laya_tiers": laya_tiers,
                    },
                )
            except Exception as err:
                messagebox.showerror("Invalid Observer Provider Config", str(err), parent=self)
                return
        else:
            laya_tiers = list(VALID_LAYA_TIERS)

        self.result = {
            "id": obs_id,
            "required": bool(self.var_required.get()),
            "runner_enabled": runner_enabled,
            "provider_type": provider_type,
            "model": model,
            "credential_key_id": vault_id,
            "base_url": base_url,
            "context_window": ctx_window,
            "reset_threshold_pct": reset_pct,
            "use_proxy": bool(self.var_use_proxy.get()) if runner_enabled else False,
            "laya_tiers": list(laya_tiers),
        }
        self.destroy()


# ----------------------------------------------------------------------
# Main Multi-Agent Review Settings Tab
# ----------------------------------------------------------------------
class ReviewSettingsTab:
    """Builds and persists the Multi-Agent Review tab inside `SettingsDialog`."""

    def __init__(
        self,
        dialog: tk.Toplevel,
        *,
        workspace_dir: Optional[Path] = None,
        orchestrator_dir: Optional[Path] = None,
        running_mode: bool = False,
        theme_manager: Any = None,
        get_proxy_config: Optional[Callable[[], Any]] = None,
        credential_vault_path: Optional[Path] = None,
        default_policy: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.dialog = dialog
        self.workspace_dir = workspace_dir
        self.orchestrator_dir = orchestrator_dir
        self.running_mode = bool(running_mode)
        self.theme = theme_manager
        self._get_proxy_config = get_proxy_config
        self._credential_vault_path = credential_vault_path
        self._default_policy: Optional[Dict[str, Any]] = dict(default_policy) if isinstance(default_policy, dict) else None
        self.policy_path: Optional[Path] = self._resolve_policy_path()
        self.last_saved_policy: Optional[Dict[str, Any]] = None

        self._initial_runner_enabled: bool = False
        self._observers: List[Dict[str, Any]] = []

        self.var_authority_mode = tk.StringVar(value="user_only")
        self.var_delivery_policy = tk.StringVar(value="safe_tool_boundary")
        self.var_primary_owner = tk.StringVar(value="")
        self.var_fallback_owner = tk.StringVar(value="")
        self.var_review_gate_mode = tk.StringVar(value="off")
        self.var_gate_owner = tk.StringVar(value="")
        self.var_block_cosmetic = tk.BooleanVar(value=True)
        self.var_max_review_cycles = tk.StringVar(value="2")
        self.var_keep_alive_s = tk.StringVar(value="45")
        self.var_approval_timeout_s = tk.StringVar(value="300")
        self.var_runner_enabled = tk.BooleanVar(value=False)
        self.var_independent_first = tk.BooleanVar(value=True)
        self.var_policy_status = tk.StringVar(value="")

        self._load_from_disk()

    def _open_vault(self) -> CredentialStore:
        vault_path = self._credential_vault_path or get_default_credential_vault_path()
        forbidden = [self.workspace_dir] if self.workspace_dir is not None else []
        return CredentialStore(vault_path, forbidden_workspace_dirs=forbidden)

    def _resolve_policy_path(self) -> Optional[Path]:
        if self.orchestrator_dir is not None:
            return Path(self.orchestrator_dir) / "review_policy.json"
        if self.workspace_dir is not None and self.workspace_dir.is_dir():
            try:
                return RuntimeConfig(workspace_dir=self.workspace_dir).orchestrator_dir / "review_policy.json"
            except Exception:
                return None
        return None

    def _load_from_disk(self) -> None:
        raw: Dict[str, Any] = {}
        loaded_from_defaults = False
        if self.policy_path is not None and self.policy_path.is_file():
            loaded = read_json_safe(self.policy_path, default={})
            if isinstance(loaded, dict):
                raw = loaded
        if not isinstance(raw.get("multi_agent_review"), dict) and isinstance(self._default_policy, dict):
            default_mar = (
                self._default_policy.get("multi_agent_review")
                if isinstance(self._default_policy.get("multi_agent_review"), dict)
                else self._default_policy
            )
            if isinstance(default_mar, dict) and default_mar:
                raw = {"multi_agent_review": dict(default_mar)}
                loaded_from_defaults = True

        mar = raw.get("multi_agent_review") if isinstance(raw.get("multi_agent_review"), dict) else {}
        live_pol = mar.get("live_request_policy") if isinstance(mar.get("live_request_policy"), dict) else {}
        gate_cfg = mar.get("review_gate") if isinstance(mar.get("review_gate"), dict) else {}
        room_cfg = mar.get("review_room") if isinstance(mar.get("review_room"), dict) else {}
        runner_cfg = mar.get("observer_runner") if isinstance(mar.get("observer_runner"), dict) else {}
        providers_cfg = runner_cfg.get("providers") if isinstance(runner_cfg.get("providers"), dict) else {}
        observers_cfg = mar.get("observers") if isinstance(mar.get("observers"), dict) else {}

        self.var_authority_mode.set(str(live_pol.get("authority_mode") or "user_only"))
        self.var_delivery_policy.set(str(live_pol.get("delivery_policy") or "safe_tool_boundary"))
        self.var_primary_owner.set(str(live_pol.get("primary_owner") or ""))
        self.var_fallback_owner.set(str(live_pol.get("fallback_owner") or ""))
        self.var_review_gate_mode.set(str(gate_cfg.get("mode") or "off"))
        self.var_gate_owner.set(
            str(gate_cfg.get("lead_reviewer_actor_id") or gate_cfg.get("owner_actor_id") or "")
        )
        self.var_block_cosmetic.set(bool(live_pol.get("block_cosmetic_findings", True)))
        self.var_max_review_cycles.set(
            str(int(gate_cfg.get("max_review_cycles_per_phase", live_pol.get("max_review_cycles_per_phase", 2)) or 2))
        )
        self.var_keep_alive_s.set(str(int(float(gate_cfg.get("keep_alive_interval_s", 45) or 45))))
        self.var_approval_timeout_s.set(str(int(float(gate_cfg.get("approval_timeout_s", 300) or 300))))

        self._initial_runner_enabled = bool(runner_cfg.get("enabled", False))
        self.var_runner_enabled.set(self._initial_runner_enabled)
        self.var_independent_first.set(bool(room_cfg.get("independent_first", True)))

        req_raw = mar.get("required_independent_observers")
        if isinstance(req_raw, list):
            req_set = {_normalize_observer_key(str(x)) for x in req_raw if _normalize_observer_key(str(x))}
        else:
            req_set = {"gpt", "gemini"}

        ordered_ids: List[str] = []
        for src_id in list(req_set) + list(providers_cfg.keys()) + list(observers_cfg.keys()):
            norm = _normalize_observer_key(str(src_id))
            if norm and norm != "admin" and norm not in ordered_ids:
                ordered_ids.append(norm)
        if not ordered_ids:
            ordered_ids = ["gpt", "gemini"]

        self._observers = []
        for obs_id in ordered_ids:
            p = providers_cfg.get(obs_id) or providers_cfg.get(f"observer:{obs_id}") or {}
            if not isinstance(p, dict):
                p = {}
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
            self._observers.append(
                {
                    "id": obs_id,
                    "required": obs_id in req_set,
                    "runner_enabled": bool(p.get("enabled", False)),
                    "provider_type": str(p.get("provider_type") or default_type),
                    "model": str(p.get("model") or ""),
                    "credential_key_id": str(p.get("credential_key_id") or ""),
                    "base_url": str(p.get("base_url") or ""),
                    "context_window": ctx_val,
                    "reset_threshold_pct": rst_val,
                    "use_proxy": bool(p.get("use_proxy", False)),
                    "laya_tiers": tiers_val,
                }
            )

        if self.policy_path is None:
            if loaded_from_defaults:
                self.var_policy_status.set("Loaded from global User Defaults (select a Workspace or save as User Defaults).")
            else:
                self.var_policy_status.set("Select a Workspace folder (or check 'Save as global User Defaults') to persist Multi-Agent Review.")
        elif loaded_from_defaults:
            self.var_policy_status.set(f"Policy file: {self.policy_path} (pre-filled from User Defaults — click Apply & Save)")
        else:
            self.var_policy_status.set(f"Policy file: {self.policy_path}")

    def build(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, textvariable=self.var_policy_status, style="Muted.TLabel").pack(anchor="w", pady=(0, 6))

        # 1. Authority, Delivery & Review Gate
        f_auth = ttk.LabelFrame(parent, text=" Authority, Delivery & Phase Review Gate ", padding=8)
        f_auth.pack(fill="x", pady=(0, 8))

        r1 = ttk.Frame(f_auth, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 6))
        ttk.Label(r1, text="Authority Mode:").pack(side="left")
        ttk.Combobox(
            r1,
            textvariable=self.var_authority_mode,
            values=sorted(VALID_AUTHORITY_MODES),
            state="readonly",
            width=20,
        ).pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="Delivery:").pack(side="left")
        ttk.Combobox(
            r1,
            textvariable=self.var_delivery_policy,
            values=sorted(VALID_DELIVERY_POLICIES),
            state="readonly",
            width=20,
        ).pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="Review Gate:").pack(side="left")
        ttk.Combobox(
            r1,
            textvariable=self.var_review_gate_mode,
            values=SUPPORTED_REVIEW_GATE_MODES,
            state="readonly",
            width=22,
        ).pack(side="left", padx=(4, 0))

        r2 = ttk.Frame(f_auth, style="Panel.TFrame")
        r2.pack(fill="x", pady=(0, 6))
        ttk.Label(r2, text="Primary Owner:").pack(side="left")
        ttk.Entry(r2, textvariable=self.var_primary_owner, width=18).pack(side="left", padx=(4, 10), fill="x", expand=True)
        ttk.Label(r2, text="Fallback Owner:").pack(side="left")
        ttk.Entry(r2, textvariable=self.var_fallback_owner, width=18).pack(side="left", padx=(4, 10), fill="x", expand=True)
        ttk.Label(r2, text="Lead Reviewer:").pack(side="left")
        ttk.Entry(r2, textvariable=self.var_gate_owner, width=18).pack(side="left", padx=(4, 0), fill="x", expand=True)

        r3 = ttk.Frame(f_auth, style="Panel.TFrame")
        r3.pack(fill="x")
        ttk.Checkbutton(
            r3,
            text="Anti-Loop: Ignore cosmetic/style nitpicks",
            variable=self.var_block_cosmetic,
        ).pack(side="left", padx=(0, 10))
        ttk.Label(r3, text="Max Cycles:").pack(side="left")
        ttk.Entry(r3, textvariable=self.var_max_review_cycles, width=4).pack(side="left", padx=(4, 10))
        ttk.Label(r3, text="Keep-Alive (s):").pack(side="left")
        ttk.Entry(r3, textvariable=self.var_keep_alive_s, width=5).pack(side="left", padx=(4, 10))
        ttk.Label(r3, text="Timeout (s):").pack(side="left")
        ttk.Entry(r3, textvariable=self.var_approval_timeout_s, width=5).pack(side="left", padx=(4, 0))

        ttk.Label(
            f_auth,
            text=(
                "Phase Gate: 'off' = Pass Only (close phase automatically once checks pass); "
                "'pass_plus_lead_reviewer' = checks pass, then Lead Reviewer & Reviewers inspect phase files "
                "(local model stays warm via Keep-Alive, Delta-Only after cycle 1, cosmetic nitpicks blocked)."
            ),
            style="Muted.TLabel",
            wraplength=760,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        # 2. Dynamic N Observers (MCP + Internal API Runner with Live Fetch & Context Reset)
        f_obs = ttk.LabelFrame(
            parent,
            text=" Observers & Internal API Runner (Any N Models: Fetch from NVIDIA/OpenRouter/9Router/Custom or MCP) ",
            padding=8,
        )
        f_obs.pack(fill="both", expand=True, pady=(0, 4))

        top_bar = ttk.Frame(f_obs, style="Panel.TFrame")
        top_bar.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(
            top_bar,
            text="Enable automatic internal Observer Runner",
            variable=self.var_runner_enabled,
        ).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(
            top_bar,
            text="Require Independent-First review before Cross-Review",
            variable=self.var_independent_first,
        ).pack(side="left")

        cols = ("id", "role", "required", "mode", "proxy", "laya_tiers", "provider", "model", "context", "reset_pct", "vault_id", "base_url")
        tree_wrap = ttk.Frame(f_obs, style="Panel.TFrame")
        tree_wrap.pack(fill="both", expand=True, pady=(0, 6))
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=7)
        self.tree.heading("id", text="Observer ID")
        self.tree.heading("role", text="Role")
        self.tree.heading("required", text="Required")
        self.tree.heading("mode", text="Mode")
        self.tree.heading("proxy", text="Proxy")
        self.tree.heading("laya_tiers", text="Laya Tiers")
        self.tree.heading("provider", text="Provider")
        self.tree.heading("model", text="Model")
        self.tree.heading("context", text="Context")
        self.tree.heading("reset_pct", text="Reset @")
        self.tree.heading("vault_id", text="Vault Key ID")
        self.tree.heading("base_url", text="Base URL")
        self.tree.column("id", width=120, minwidth=80, stretch=False, anchor="w")
        self.tree.column("role", width=100, minwidth=75, stretch=False, anchor="center")
        self.tree.column("required", width=70, minwidth=55, stretch=False, anchor="center")
        self.tree.column("mode", width=80, minwidth=65, stretch=False, anchor="center")
        self.tree.column("proxy", width=62, minwidth=52, stretch=False, anchor="center")
        self.tree.column("laya_tiers", width=125, minwidth=85, stretch=False, anchor="center")
        self.tree.column("provider", width=110, minwidth=75, stretch=False, anchor="center")
        self.tree.column("model", width=165, minwidth=90, stretch=False, anchor="w")
        self.tree.column("context", width=80, minwidth=65, stretch=False, anchor="center")
        self.tree.column("reset_pct", width=72, minwidth=60, stretch=False, anchor="center")
        self.tree.column("vault_id", width=115, minwidth=75, stretch=False, anchor="w")
        self.tree.column("base_url", width=180, minwidth=95, stretch=False, anchor="w")
        attach_tree_scrollbars(tree_wrap, self.tree)
        self.tree_enhancer = TreeviewEnhancer(self.tree, theme_manager=self.theme)
        self.tree.bind("<Double-1>", lambda _e: self._edit_selected())

        btns = ttk.Frame(f_obs, style="Panel.TFrame")
        btns.pack(fill="x", pady=(0, 4))
        ttk.Button(
            btns,
            text="+ Add / Import Models (API)...",
            style="Accent.TButton",
            command=self._import_from_api,
        ).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="+ Add MCP-Only", command=self._add_mcp_observer).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Edit Selected", command=self._edit_selected).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Set Lead Reviewer", command=self._set_lead_reviewer).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Toggle Required", command=self._toggle_required).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Toggle Proxy", command=self._toggle_proxy).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="API Keys Vault...", command=self._open_api_vault_dialog).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Remove", style="Danger.TButton", command=self._remove_selected).pack(side="right")

        ttk.Label(
            f_obs,
            text=(
                "Tip: Click '+ Add / Import Models (API)...' to connect one Base URL + API Key (NVIDIA NIM, OpenRouter, "
                "9Router, Gemini, or custom), fetch models with Context Windows, and configure EACH model independently "
                "(Context, Reset %, Proxy, and Laya Tiers) before adding. API keys stay encrypted in LAPO Vault."
            ),
            style="Muted.TLabel",
            wraplength=820,
            justify="left",
        ).pack(anchor="w", pady=(2, 0))

        self._refresh_tree()

    def _refresh_tree(self) -> None:
        if not hasattr(self, "tree"):
            return
        for row in self.tree.get_children():
            self.tree.delete(row)
        lead_raw = self.var_gate_owner.get().strip().lower()
        for item in self._observers:
            is_runner = bool(item.get("runner_enabled"))
            mode_lbl = "Runner" if is_runner else "MCP-Only"
            actor_ref = f"observer:{item['id']}"
            is_lead = lead_raw in (actor_ref, item["id"])
            ctx_val = item.get("context_window")
            if is_runner:
                if ctx_val:
                    ctx_lbl = format_context_window(ctx_val)
                else:
                    inferred = infer_known_context_window(str(item.get("model") or ""))
                    ctx_lbl = format_context_window(inferred, source="inferred") if inferred else "Auto"
                rst = float(item.get("reset_threshold_pct", 0.80) or 0.80)
                rst_lbl = f"{int(round(rst * 100 if rst <= 1.0 else rst))}%"
                proxy_lbl = "Yes" if item.get("use_proxy") else "No"
                tiers_lbl = format_laya_tiers(item.get("laya_tiers") or list(VALID_LAYA_TIERS))
            else:
                ctx_lbl = "-"
                rst_lbl = "-"
                proxy_lbl = "-"
                tiers_lbl = "-"
            self.tree.insert(
                "",
                "end",
                iid=item["id"],
                values=(
                    actor_ref,
                    "Lead Reviewer" if is_lead else "Reviewer",
                    "Yes" if item.get("required") else "No",
                    mode_lbl,
                    proxy_lbl,
                    tiers_lbl,
                    item.get("provider_type") if is_runner else "-",
                    item.get("model") if is_runner else "-",
                    ctx_lbl,
                    rst_lbl,
                    item.get("credential_key_id") if is_runner else "-",
                    item.get("base_url") or ("(default)" if is_runner else "-"),
                ),
            )
        if hasattr(self, "tree_enhancer"):
            self.tree_enhancer.reapply_zebra_tags()

    def _open_api_vault_dialog(self) -> None:
        dlg = _ProviderVaultDialog(self.dialog, vault=self._open_vault(), theme_manager=self.theme)
        self.dialog.wait_window(dlg)

    def _import_from_api(self) -> None:
        existing_ids = [item["id"] for item in self._observers]
        dlg = _BulkApiImportDialog(
            self.dialog,
            vault=self._open_vault(),
            existing_observer_ids=existing_ids,
            get_proxy_config=self._get_proxy_config,
            theme_manager=self.theme,
        )
        self.dialog.wait_window(dlg)
        if not dlg.result:
            return
        added = 0
        for entry in dlg.result:
            if not any(item["id"] == entry["id"] for item in self._observers):
                self._observers.append(entry)
                added += 1
        self._refresh_tree()
        if added > 0:
            messagebox.showinfo(
                "Observers Imported",
                f"Added {added} API observer(s) to the list.\nClick 'Apply & Save' to persist review_policy.json.",
                parent=self.dialog,
            )

    def _set_lead_reviewer(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        obs_id = str(sel[0])
        actor_ref = f"observer:{obs_id}"
        self.var_gate_owner.set(actor_ref)
        if not self.var_primary_owner.get().strip():
            self.var_primary_owner.set(actor_ref)
        self._refresh_tree()

    def _add_mcp_observer(self) -> None:
        dlg = _ObserverEditorDialog(
            self.dialog,
            initial={"runner_enabled": False},
            editing=False,
            vault=self._open_vault(),
            get_proxy_config=self._get_proxy_config,
            theme_manager=self.theme,
        )
        self.dialog.wait_window(dlg)
        if not dlg.result:
            return
        obs_id = dlg.result["id"]
        if any(item["id"] == obs_id for item in self._observers):
            messagebox.showwarning("Duplicate Observer", f"Observer '{obs_id}' already exists.", parent=self.dialog)
            return
        self._observers.append(dlg.result)
        self._refresh_tree()

    def _add_observer(self) -> None:
        self._import_from_api()

    def _edit_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        obs_id = str(sel[0])
        idx = next((i for i, item in enumerate(self._observers) if item["id"] == obs_id), None)
        if idx is None:
            return
        dlg = _ObserverEditorDialog(
            self.dialog,
            initial=self._observers[idx],
            editing=True,
            vault=self._open_vault(),
            get_proxy_config=self._get_proxy_config,
            theme_manager=self.theme,
        )
        self.dialog.wait_window(dlg)
        if dlg.result:
            self._observers[idx] = dlg.result
            self._refresh_tree()

    def _toggle_required(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        obs_id = str(sel[0])
        for item in self._observers:
            if item["id"] == obs_id:
                item["required"] = not bool(item.get("required"))
                break
        self._refresh_tree()

    def _toggle_proxy(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        obs_id = str(sel[0])
        for item in self._observers:
            if item["id"] == obs_id:
                if not item.get("runner_enabled"):
                    messagebox.showinfo(
                        "MCP-Only Observer",
                        "Per-agent Proxy applies to Internal API Runner observers only.",
                        parent=self.dialog,
                    )
                    return
                item["use_proxy"] = not bool(item.get("use_proxy"))
                break
        self._refresh_tree()

    def _remove_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        obs_id = str(sel[0])
        self._observers = [item for item in self._observers if item["id"] != obs_id]
        self._refresh_tree()

    def reset_defaults(self) -> None:
        self.var_authority_mode.set("user_only")
        self.var_delivery_policy.set("safe_tool_boundary")
        self.var_primary_owner.set("")
        self.var_fallback_owner.set("")
        self.var_review_gate_mode.set("off")
        self.var_gate_owner.set("")
        self.var_block_cosmetic.set(True)
        self.var_max_review_cycles.set("2")
        self.var_keep_alive_s.set("45")
        self.var_approval_timeout_s.set("300")
        self.var_runner_enabled.set(False)
        self.var_independent_first.set(True)
        self._observers = [
            {
                "id": "gpt",
                "required": True,
                "runner_enabled": False,
                "provider_type": "openai",
                "model": "",
                "credential_key_id": "observer-openai",
                "base_url": "",
                "context_window": None,
                "reset_threshold_pct": 0.80,
                "use_proxy": False,
                "laya_tiers": list(VALID_LAYA_TIERS),
            },
            {
                "id": "gemini",
                "required": True,
                "runner_enabled": False,
                "provider_type": "gemini",
                "model": "",
                "credential_key_id": "observer-gemini",
                "base_url": "",
                "context_window": None,
                "reset_threshold_pct": 0.80,
                "use_proxy": False,
                "laya_tiers": list(VALID_LAYA_TIERS),
            },
        ]
        self._refresh_tree()

    def validate_and_save(self, *, confirm_privacy: bool = True) -> bool:
        """Validate settings, store `self.last_saved_policy`, and atomically persist `review_policy.json` if a workspace is active."""
        runner_enabled = bool(self.var_runner_enabled.get())
        independent_first = bool(self.var_independent_first.get())
        gate_mode = self.var_review_gate_mode.get().strip().lower() or "off"

        required_actors = [f"observer:{item['id']}" for item in self._observers if item.get("required")]
        if independent_first and not required_actors:
            raise ValueError("Independent-first review requires at least one observer marked as Required.")

        runner_providers: Dict[str, Dict[str, Any]] = {}
        enabled_runner_count = 0
        for item in self._observers:
            obs_id = item["id"]
            is_enabled = bool(item.get("runner_enabled"))
            ctx_win = item.get("context_window")
            rst_pct = float(item.get("reset_threshold_pct", 0.80) or 0.80)
            if rst_pct > 1.0:
                rst_pct = rst_pct / 100.0
            use_proxy = bool(item.get("use_proxy", False))
            laya_tiers = list(normalize_laya_tiers(item.get("laya_tiers")))
            if is_enabled:
                if not item.get("model") or not item.get("credential_key_id"):
                    raise ValueError(
                        f"Observer '{obs_id}' is enabled for the Internal Runner and requires Model and Vault Key ID."
                    )
                ObserverProviderConfig.from_dict(
                    obs_id,
                    {
                        "enabled": True,
                        "provider_type": item.get("provider_type") or "openai",
                        "model": item.get("model") or "",
                        "credential_key_id": item.get("credential_key_id") or "",
                        "base_url": item.get("base_url") or "",
                        "context_window": ctx_win,
                        "reset_threshold_pct": rst_pct,
                        "use_proxy": use_proxy,
                        "laya_tiers": laya_tiers,
                    },
                )
                enabled_runner_count += 1
            if is_enabled or item.get("model") or item.get("credential_key_id") or item.get("base_url"):
                entry: Dict[str, Any] = {
                    "enabled": is_enabled,
                    "provider_type": item.get("provider_type") or "openai",
                    "model": item.get("model") or "",
                    "credential_key_id": item.get("credential_key_id") or "",
                    "reset_threshold_pct": round(rst_pct, 4),
                    "use_proxy": use_proxy,
                    "laya_tiers": laya_tiers,
                }
                if ctx_win:
                    entry["context_window"] = int(ctx_win)
                if item.get("base_url"):
                    entry["base_url"] = item["base_url"]
                runner_providers[obs_id] = entry

        if runner_enabled and enabled_runner_count < 1:
            raise ValueError(
                "Enable at least one observer in the Internal API Runner before enabling automatic reviews."
            )
        if gate_mode in ("required_findings_resolved", "required_owner_review") and not runner_enabled:
            raise ValueError(
                f"Review Gate mode '{gate_mode}' requires the Internal Observer Runner to be enabled."
            )

        # Load existing file preserving unrelated keys
        if self.policy_path is not None and self.policy_path.is_file():
            try:
                raw = json.loads(self.policy_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ValueError("review_policy.json is unreadable or malformed; refusing to overwrite.") from exc
            if not isinstance(raw, dict):
                raise ValueError("review_policy.json root must be a JSON object.")
        else:
            raw = {}

        mar = dict(raw.get("multi_agent_review") or {}) if isinstance(raw.get("multi_agent_review"), dict) else {}
        live_pol = dict(mar.get("live_request_policy") or {}) if isinstance(mar.get("live_request_policy"), dict) else {}
        live_pol["authority_mode"] = self.var_authority_mode.get().strip() or "user_only"
        live_pol["delivery_policy"] = self.var_delivery_policy.get().strip() or "safe_tool_boundary"
        live_pol["primary_owner"] = self.var_primary_owner.get().strip() or None
        live_pol["fallback_owner"] = self.var_fallback_owner.get().strip() or None
        live_pol["block_cosmetic_findings"] = bool(self.var_block_cosmetic.get())
        try:
            max_cycles = max(1, min(int(self.var_max_review_cycles.get().strip() or "2"), 10))
        except ValueError:
            raise ValueError("Max Cycles must be an integer between 1 and 10.")
        try:
            keep_alive_s = max(10.0, min(float(self.var_keep_alive_s.get().strip() or "45"), 300.0))
        except ValueError:
            raise ValueError("Keep-Alive (s) must be a number between 10 and 300.")
        try:
            timeout_s = max(30.0, min(float(self.var_approval_timeout_s.get().strip() or "300"), 3600.0))
        except ValueError:
            raise ValueError("Timeout (s) must be a number between 30 and 3600.")
        live_pol["max_review_cycles_per_phase"] = max_cycles
        live_pol["policy_id"] = live_pol["authority_mode"]
        validated_arb = ArbiterPolicy.from_dict(live_pol)

        if confirm_privacy and runner_enabled and not self._initial_runner_enabled:
            if not messagebox.askyesno(
                "Enable Automatic Code Review",
                "When enabled, LAPO will send policy-allowed committed source revisions and diffs "
                "to the enabled Internal Runner provider endpoints. API keys stay in the LAPO vault. Continue?",
                parent=self.dialog,
            ):
                return False

        room_cfg = dict(mar.get("review_room") or {}) if isinstance(mar.get("review_room"), dict) else {}
        room_cfg.setdefault("enabled", True)
        room_cfg["independent_first"] = independent_first
        room_cfg.setdefault("allow_observer_discussion", True)
        room_cfg["workspace_isolation"] = True

        runner_cfg = dict(mar.get("observer_runner") or {}) if isinstance(mar.get("observer_runner"), dict) else {}
        runner_cfg["enabled"] = runner_enabled
        runner_cfg["providers"] = runner_providers
        sched_cfg = dict(runner_cfg.get("scheduler") or {}) if isinstance(runner_cfg.get("scheduler"), dict) else {}
        sched_cfg.setdefault("debounce_seconds", 6)
        sched_cfg.setdefault("min_interval_seconds", 30)
        sched_cfg.setdefault("max_pending_phases", 8)
        sched_cfg.setdefault("max_files_per_review", 12)
        # Upgrade legacy 18000 default to 64000 so full architecture/design docs are not mid-truncated.
        if "max_chars_per_file" not in sched_cfg or int(sched_cfg.get("max_chars_per_file") or 0) == 18000:
            sched_cfg["max_chars_per_file"] = 64000
        runner_cfg["scheduler"] = sched_cfg

        gate_cfg = dict(mar.get("review_gate") or {}) if isinstance(mar.get("review_gate"), dict) else {}
        gate_cfg["mode"] = gate_mode
        gate_cfg["max_review_cycles_per_phase"] = max_cycles
        gate_cfg["keep_alive_interval_s"] = keep_alive_s
        gate_cfg["approval_timeout_s"] = timeout_s
        gate_owner = self.var_gate_owner.get().strip()
        if gate_owner:
            gate_cfg["owner_actor_id"] = gate_owner
            gate_cfg["lead_reviewer_actor_id"] = gate_owner
        else:
            gate_cfg.pop("owner_actor_id", None)
            gate_cfg.pop("lead_reviewer_actor_id", None)

        mar.setdefault("enabled", True)
        mar["required_independent_observers"] = required_actors
        mar["review_room"] = room_cfg
        mar["observer_runner"] = runner_cfg
        mar["review_gate"] = gate_cfg
        mar["live_request_policy"] = validated_arb.to_dict()
        raw["multi_agent_review"] = mar

        self.last_saved_policy = dict(mar)
        if self.policy_path is not None:
            atomic_write_json(self.policy_path, raw)
        self._initial_runner_enabled = runner_enabled
        return True
