"""Executor Requests inspector for locked-file edit requests with Laya triage & Approve/Reject."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk
from typing import Any, Callable, Dict, List, Optional

from lapo.config import RuntimeConfig, SUPPORTED_EXECUTOR_REQUEST_POLICIES
from lapo.core.executor_request_manager import ExecutorRequestManager
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.live_request_manager import LiveRequestManager
from lapo.ui.treeview_helpers import TreeviewEnhancer, attach_tree_scrollbars


class ExecutorRequestsPanel(ttk.LabelFrame):
    """Displays structured Executor locked-file edit requests, Laya triage verdicts, and Approve/Reject actions."""

    def __init__(
        self,
        parent: tk.Widget,
        get_workspace_dir: Callable[[], Optional[Path]],
        get_active_request_manager: Callable[[], Optional[ExecutorRequestManager]],
        get_active_lock_manager: Callable[[], Optional[FileLockManager]],
        get_active_live_request_manager: Callable[[], Optional[LiveRequestManager]],
        get_policy: Optional[Callable[[], str]] = None,
        on_policy_changed: Optional[Callable[[str], None]] = None,
        on_locks_changed: Optional[Callable[[], None]] = None,
        on_log: Optional[Callable[[str, str], None]] = None,
        theme_manager: Any = None,
    ) -> None:
        super().__init__(parent, text=" Executor Requests (Locked-File Repairs & Laya Triage) ", padding=8)
        self._get_workspace_dir = get_workspace_dir
        self._get_active_request_manager = get_active_request_manager
        self._get_active_lock_manager = get_active_lock_manager
        self._get_active_live_request_manager = get_active_live_request_manager
        self._get_policy = get_policy
        self._on_policy_changed = on_policy_changed
        self._on_locks_changed = on_locks_changed
        self._on_log = on_log
        self._theme = theme_manager
        self._items_by_id: Dict[str, Dict[str, Any]] = {}
        init_pol = (get_policy() if callable(get_policy) else "manual_approval") or "manual_approval"
        self.var_policy = tk.StringVar(value=init_pol)
        self._build_ui()

    def _build_ui(self) -> None:
        toolbar = ttk.Frame(self, style="Panel.TFrame")
        toolbar.pack(fill="x", pady=(0, 6))
        ttk.Button(toolbar, text="\U0001f504 Refresh", command=self.refresh_from_disk).pack(side="left", padx=(0, 6))
        ttk.Label(toolbar, text="Policy:").pack(side="left", padx=(4, 4))
        self.combo_policy = ttk.Combobox(
            toolbar,
            textvariable=self.var_policy,
            values=list(SUPPORTED_EXECUTOR_REQUEST_POLICIES),
            state="readonly",
            width=22,
        )
        self.combo_policy.pack(side="left", padx=(0, 6))
        self.combo_policy.bind("<<ComboboxSelected>>", self._handle_policy_select)
        ttk.Button(
            toolbar,
            text="\u274c Reject",
            style="Danger.TButton",
            command=self.reject_selected,
        ).pack(side="right", padx=(4, 0))
        ttk.Button(
            toolbar,
            text="\U0001f513 Approve & Unlock",
            style="Success.TButton",
            command=self.approve_selected,
        ).pack(side="right")

        cols = ("id", "path", "severity", "laya", "status")
        tree_wrap = ttk.Frame(self, style="Panel.TFrame")
        tree_wrap.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=6)
        self.tree.heading("id", text="Request ID")
        self.tree.heading("path", text="Locked File")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("laya", text="Laya Triage")
        self.tree.heading("status", text="Status")
        self.tree.column("id", width=115, minwidth=90, stretch=False, anchor="w")
        self.tree.column("path", width=210, minwidth=110, stretch=True, anchor="w")
        self.tree.column("severity", width=80, minwidth=60, stretch=False, anchor="center")
        self.tree.column("laya", width=120, minwidth=90, stretch=False, anchor="center")
        self.tree.column("status", width=85, minwidth=70, stretch=False, anchor="center")
        attach_tree_scrollbars(tree_wrap, self.tree)
        self.tree_enhancer = TreeviewEnhancer(self.tree, theme_manager=self._theme)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        ttk.Label(self, text="Selected Request Details & Laya Rationale:", style="Muted.TLabel").pack(
            anchor="w", pady=(6, 2)
        )
        self.detail_text = tk.Text(self, height=7, wrap="word", font=("Consolas", 9), state="disabled")
        if self._theme is not None:
            self._theme.style_text_widget(self.detail_text)
        self.detail_text.pack(fill="x", pady=(0, 4))

        self.lbl_summary = ttk.Label(self, text="Executor Requests: 0 pending", style="Muted.TLabel")
        self.lbl_summary.pack(anchor="w")

    def apply_theme(self) -> None:
        if self._theme is not None:
            try:
                self._theme.style_text_widget(self.detail_text)
            except Exception:
                pass
        if hasattr(self, "tree_enhancer"):
            self.tree_enhancer.reapply_zebra_tags()

    def _handle_policy_select(self, _evt: object = None) -> None:
        pol = self.var_policy.get().strip() or "manual_approval"
        if callable(self._on_policy_changed):
            self._on_policy_changed(pol)

    def _resolve_managers(
        self,
    ) -> tuple[Optional[ExecutorRequestManager], Optional[FileLockManager], Optional[LiveRequestManager]]:
        req_mgr = self._get_active_request_manager()
        lock_mgr = self._get_active_lock_manager()
        live_mgr = self._get_active_live_request_manager()
        ws = self._get_workspace_dir()
        if ws is None or not ws.is_dir():
            return req_mgr, lock_mgr, live_mgr
        cfg: Optional[RuntimeConfig] = None
        if req_mgr is None:
            cfg = cfg or RuntimeConfig(workspace_dir=ws)
            req_mgr = ExecutorRequestManager(cfg)
        if lock_mgr is None:
            cfg = cfg or RuntimeConfig(workspace_dir=ws)
            lock_mgr = FileLockManager(cfg)
        if live_mgr is None:
            cfg = cfg or RuntimeConfig(workspace_dir=ws)
            live_mgr = LiveRequestManager(cfg)
        return req_mgr, lock_mgr, live_mgr

    def refresh_from_disk(self) -> None:
        if callable(self._get_policy):
            try:
                cur_pol = self._get_policy()
                if cur_pol in SUPPORTED_EXECUTOR_REQUEST_POLICIES:
                    self.var_policy.set(cur_pol)
            except Exception:
                pass
        req_mgr, _, _ = self._resolve_managers()
        if req_mgr is None:
            self.update_view([])
            return
        self.update_view(req_mgr.list_requests_dicts())

    def update_view(self, requests: List[Dict[str, Any]]) -> None:
        prev_sel = self.tree.selection()
        prev_id = prev_sel[0] if prev_sel else None
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._items_by_id = {}
        pending = 0
        for entry in requests:
            rid = str(entry.get("request_id") or "")
            if not rid:
                continue
            self._items_by_id[rid] = entry
            status = str(entry.get("status") or "pending")
            if status == "pending":
                pending += 1
            triage = entry.get("laya_triage") if isinstance(entry.get("laya_triage"), dict) else {}
            verdict = str(triage.get("verdict") or "review")
            laya_src = str(triage.get("source") or "heuristic")
            laya_lbl = f"{verdict} ({laya_src})"
            self.tree.insert(
                "",
                "end",
                iid=rid,
                values=(
                    rid,
                    entry.get("path", ""),
                    entry.get("severity", "bug"),
                    laya_lbl,
                    status,
                ),
            )
        if hasattr(self, "tree_enhancer"):
            self.tree_enhancer.reapply_zebra_tags()
        self.lbl_summary.configure(text=f"Executor Requests: {pending} pending ({len(requests)} total)")
        if prev_id and prev_id in self._items_by_id:
            self.tree.selection_set(prev_id)
            self._show_details(self._items_by_id[prev_id])
        else:
            self._show_details(None)

    def _on_select(self, _evt: object = None) -> None:
        sel = self.tree.selection()
        if not sel:
            self._show_details(None)
            return
        self._show_details(self._items_by_id.get(sel[0]))

    def _show_details(self, entry: Optional[Dict[str, Any]]) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        if entry is not None:
            triage = entry.get("laya_triage") if isinstance(entry.get("laya_triage"), dict) else {}
            lines = [
                f"Request: {entry.get('request_id')} | Status: {entry.get('status')} | File: {entry.get('path')} (Owner P{entry.get('owner_phase_id')})",
                f"Severity: {entry.get('severity')} | Laya Verdict: {triage.get('verdict', 'review')} -> {triage.get('recommended_action', 'review')}",
                f"Laya Rationale: {triage.get('rationale', '-')}",
                f"Reason: {entry.get('reason', '')}",
            ]
            if entry.get("proposed_change"):
                lines.append(f"Proposed Change:\n{entry.get('proposed_change')}")
            if entry.get("decided_by"):
                lines.append(f"Decision: {entry.get('status')} by {entry.get('decided_by')} ({entry.get('decision_note', '')})")
            self.detail_text.insert("1.0", "\n".join(lines))
        self.detail_text.configure(state="disabled")

    def approve_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Select a pending Executor request first.", parent=self)
            return
        rid = sel[0]
        entry = self._items_by_id.get(rid)
        if not entry or entry.get("status") != "pending":
            messagebox.showinfo("Not Pending", "Only pending requests can be approved.", parent=self)
            return
        rel_path = entry.get("path", "")
        confirmed = messagebox.askyesno(
            "Approve & Unlock for Repair",
            f"Approve request {rid} and unlock '{rel_path}' into the Repair Queue?\n\n"
            "LAPO will notify the Executor via Live Request to re-read and repair this file.",
            parent=self,
        )
        if not confirmed:
            return
        note = (
            simpledialog.askstring(
                "Approval Note",
                f"Optional operator note for '{rel_path}':",
                initialvalue="Approved for targeted repair",
                parent=self,
            )
            or ""
        )
        req_mgr, lock_mgr, live_mgr = self._resolve_managers()
        if req_mgr is None:
            return
        try:
            req_mgr.approve_request(
                rid,
                decided_by="user:gui",
                note=note,
                lock_manager=lock_mgr,
                live_request_manager=live_mgr,
            )
            self.refresh_from_disk()
            if callable(self._on_locks_changed):
                self._on_locks_changed()
            if self._on_log:
                self._on_log(f"Approved Executor request {rid} -> unlocked '{rel_path}'.", "success")
        except Exception as err:
            messagebox.showerror("Approve Error", str(err), parent=self)

    def reject_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Select a pending Executor request first.", parent=self)
            return
        rid = sel[0]
        entry = self._items_by_id.get(rid)
        if not entry or entry.get("status") != "pending":
            messagebox.showinfo("Not Pending", "Only pending requests can be rejected.", parent=self)
            return
        rel_path = entry.get("path", "")
        note = simpledialog.askstring(
            "Reject Executor Request",
            f"Optional rejection reason for '{rel_path}':",
            initialvalue="Ignorable/cosmetic — keep locked file intact",
            parent=self,
        )
        if note is None:
            return
        req_mgr, _, live_mgr = self._resolve_managers()
        if req_mgr is None:
            return
        try:
            req_mgr.reject_request(
                rid,
                decided_by="user:gui",
                note=note,
                live_request_manager=live_mgr,
            )
            self.refresh_from_disk()
            if self._on_log:
                self._on_log(f"Rejected Executor request {rid} for '{rel_path}'.", "info")
        except Exception as err:
            messagebox.showerror("Reject Error", str(err), parent=self)
