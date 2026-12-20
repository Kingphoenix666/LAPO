"""
Multi-Agent Review & Authority Control Panel for LAPO Desktop GUI.

Provides live operator visibility into Review Room arbitration status,
pause/resume controls, manual review trigger, phase gate approval, and
approval/rejection of observer proposals and conflicts. Full policy and
dynamic N-observer configuration lives in `SettingsDialog` -> Multi-Agent Review.
Strictly isolated from Laya (`lapo.supervision`), Strata telemetry, and the MCP SDK.
"""

from __future__ import annotations

import json
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.core.live_request_manager import LiveRequestManager
from lapo.core.phase_manager import PhaseManager
from lapo.models import read_json_safe
from lapo.review.arbiter import ArbiterPolicy
from lapo.review.bridge import ReviewLiveRequestBridge
from lapo.review.gate import PhaseReviewGate
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom
from lapo.ui.treeview_helpers import TreeviewEnhancer, attach_tree_scrollbars


class ReviewPanel(ttk.LabelFrame):
    """Displays Multi-Agent Review live status, quick controls, and pending proposals/conflicts."""

    def __init__(
        self,
        parent: tk.Widget,
        get_workspace_dir: Callable[[], Optional[Path]],
        get_active_bridge: Callable[[], Optional[ReviewLiveRequestBridge]],
        get_active_runner: Optional[Callable[[], Any]] = None,
        get_active_phase_id: Optional[Callable[[], Optional[int]]] = None,
        get_orchestrator_dir: Optional[Callable[[], Optional[Path]]] = None,
        on_open_settings: Optional[Callable[[], None]] = None,
        on_log: Optional[Callable[[str, str], None]] = None,
        theme_manager: Any = None,
        get_active_executor_loop: Optional[Callable[[], bool]] = None,
        get_is_closing: Optional[Callable[[], bool]] = None,
    ) -> None:
        super().__init__(parent, text=" Multi-Agent Review & Authority Controls ", padding=8)
        self._get_workspace_dir = get_workspace_dir
        self._get_active_bridge = get_active_bridge
        self._get_active_runner = get_active_runner
        self._get_active_phase_id = get_active_phase_id
        self._get_orchestrator_dir = get_orchestrator_dir
        self._get_active_executor_loop = get_active_executor_loop or (lambda: False)
        self._get_is_closing = get_is_closing or (lambda: False)
        self._on_open_settings = on_open_settings
        self._on_log = on_log
        self._theme = theme_manager

        self._proposals_by_id: Dict[str, Dict[str, Any]] = {}
        self._paused: bool = False
        self._poll_after_id: Optional[str] = None
        self._refresh_in_progress = False
        self._destroyed = False
        notebook_candidate: Optional[tk.Widget] = parent
        while notebook_candidate is not None and not isinstance(notebook_candidate, ttk.Notebook):
            notebook_candidate = getattr(notebook_candidate, "master", None)
        self._notebook_parent = (
            notebook_candidate if isinstance(notebook_candidate, ttk.Notebook) else None
        )
        self._notebook_binding_id: Optional[str] = None

        # Policy state mirrors (editable via SettingsDialog -> Multi-Agent Review)
        self.var_authority_mode = tk.StringVar(value="user_only")
        self.var_primary_owner = tk.StringVar(value="")
        self.var_fallback_owner = tk.StringVar(value="")
        self.var_delivery_policy = tk.StringVar(value="safe_tool_boundary")
        self.var_runner_enabled = tk.BooleanVar(value=False)
        self.var_review_gate_mode = tk.StringVar(value="off")

        self.var_summary = tk.StringVar(value="Review Arbiter: Select a workspace and click Refresh.")
        self.var_runner_summary = tk.StringVar(value="Observer Runner: disabled · Gate: off")
        self.var_review_room_summary = tk.StringVar(
            value="Review Room: waiting for workspace data. This is separate from the Arbiter Proposal Queue."
        )

        self._build_ui()
        self.bind("<Destroy>", self._on_panel_destroy, add="+")
        if self._notebook_parent is not None:
            self._notebook_binding_id = self._notebook_parent.bind(
                "<<NotebookTabChanged>>", self._on_notebook_tab_changed, add="+"
            )
        self.after_idle(self._schedule_auto_refresh)

    def _on_notebook_tab_changed(self, _event: Optional[tk.Event] = None) -> None:
        if self._destroyed:
            return
        try:
            if not self.winfo_exists():
                self._destroyed = True
                return
            # Notebook event dispatch may precede the geometry/map update. Schedule
            # after idle so the selected tab's mapped state is authoritative.
            self.after_idle(self._schedule_auto_refresh)
            if not self.winfo_ismapped():
                self._cancel_auto_refresh()
        except tk.TclError:
            self._destroyed = True

    def _on_panel_destroy(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        self._destroyed = True
        if self._notebook_parent is not None and self._notebook_binding_id:
            try:
                self._notebook_parent.unbind("<<NotebookTabChanged>>", self._notebook_binding_id)
            except tk.TclError:
                pass
            self._notebook_binding_id = None
        if self._poll_after_id is not None:
            try:
                self.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
            self._poll_after_id = None

    def _cancel_auto_refresh(self) -> None:
        if self._poll_after_id is None:
            return
        try:
            self.after_cancel(self._poll_after_id)
        except tk.TclError:
            pass
        self._poll_after_id = None

    def _schedule_auto_refresh(self) -> None:
        if self._destroyed or self._paused or self._poll_after_id is not None:
            return
        try:
            if not self.winfo_exists() or not self.winfo_ismapped() or self._get_is_closing():
                return
            self._poll_after_id = self.after(5000, self._poll_auto_refresh)
        except Exception:
            self._poll_after_id = None

    def _poll_auto_refresh(self) -> None:
        self._poll_after_id = None
        if self._destroyed:
            return
        try:
            if not self.winfo_exists():
                self._destroyed = True
                return
            closing = bool(self._get_is_closing())
            visible = bool(self.winfo_ismapped())
        except Exception:
            closing = True
            visible = False

        if closing:
            return
        if visible and not self._paused and not self._refresh_in_progress:
            self._refresh_in_progress = True
            try:
                self.refresh_from_disk(preserve_view=True)
            except tk.TclError:
                self._destroyed = True
            except Exception as err:
                self._log(f"[REVIEW] Automatic refresh skipped: {err}", "warning")
            finally:
                self._refresh_in_progress = False
        self._schedule_auto_refresh()

    def _build_ui(self) -> None:
        # 1. Compact Toolbar
        toolbar = ttk.Frame(self, style="Panel.TFrame")
        toolbar.pack(fill="x", pady=(0, 6))
        ttk.Button(toolbar, text="\U0001f504 Refresh", command=self.refresh_from_disk).pack(side="left", padx=(0, 4))
        ttk.Button(toolbar, text="Evaluate Now", command=self.evaluate_now).pack(side="left", padx=(0, 4))
        self.btn_run_review = ttk.Button(
            toolbar,
            text="Run Review Now",
            command=self.run_observer_review_now,
            state="disabled",
        )
        self.btn_run_review.pack(side="left", padx=(0, 4))
        self.btn_toggle_pause = ttk.Button(
            toolbar, text="\u23f8 Pause Observers", style="Warning.TButton", command=self.toggle_pause
        )
        self.btn_toggle_pause.pack(side="left", padx=(0, 4))
        self.btn_settings = ttk.Button(
            toolbar,
            text="\u2699 Settings...",
            style="Accent.TButton",
            command=self._open_settings,
            state="normal" if self._on_open_settings is not None else "disabled",
        )
        self.btn_settings.pack(side="right")

        # 2. Live Status Summary Lines
        self.lbl_summary = ttk.Label(self, textvariable=self.var_summary, style="Muted.TLabel")
        self.lbl_summary.pack(anchor="w", pady=(0, 2))
        self.lbl_runner_summary = ttk.Label(self, textvariable=self.var_runner_summary, style="Muted.TLabel")
        self.lbl_runner_summary.pack(anchor="w", pady=(0, 4))

        # 3. Independent Review Room visibility is deliberately separate from Arbiter proposals.
        room_frame = ttk.LabelFrame(
            self,
            text=" Review Room · Independent Pass & Cross-Review ",
            padding=6,
        )
        room_frame.pack(fill="x", pady=(0, 6))
        self.lbl_review_room = ttk.Label(
            room_frame,
            textvariable=self.var_review_room_summary,
            style="Muted.TLabel",
            wraplength=1100,
            justify="left",
        )
        self.lbl_review_room.pack(anchor="w", fill="x", pady=(0, 4))
        room_text_wrap = ttk.Frame(room_frame, style="Panel.TFrame")
        room_text_wrap.pack(fill="both", expand=True)
        self.review_room_text = tk.Text(
            room_text_wrap,
            height=5,
            wrap="word",
            font=("Consolas", 9),
            state="disabled",
        )
        room_scroll = ttk.Scrollbar(room_text_wrap, orient="vertical", command=self.review_room_text.yview)
        self.review_room_text.configure(yscrollcommand=room_scroll.set)
        self.review_room_text.pack(side="left", fill="both", expand=True)
        room_scroll.pack(side="right", fill="y")
        if self._theme is not None:
            self._theme.style_text_widget(self.review_room_text)

        # 4. Pending Proposals & Conflicts Table (Arbiter queue; not raw Review Room messages).
        proposal_frame = ttk.LabelFrame(
            self,
            text=" Arbiter Proposal Queue · Pending Proposals & Conflicts ",
            padding=6,
        )
        proposal_frame.pack(fill="both", expand=True)
        cols = ("id", "status", "phase", "severity", "observers", "title")
        tree_wrap = ttk.Frame(proposal_frame, style="Panel.TFrame")
        tree_wrap.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=8)
        self.tree.heading("id", text="Proposal ID")
        self.tree.heading("status", text="Status")
        self.tree.heading("phase", text="Phase")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("observers", text="Observers")
        self.tree.heading("title", text="Title")
        self.tree.column("id", width=115, minwidth=90, stretch=False, anchor="w")
        self.tree.column("status", width=130, minwidth=100, stretch=False, anchor="center")
        self.tree.column("phase", width=55, minwidth=45, stretch=False, anchor="center")
        self.tree.column("severity", width=75, minwidth=60, stretch=False, anchor="center")
        self.tree.column("observers", width=130, minwidth=90, stretch=False, anchor="w")
        self.tree.column("title", width=240, minwidth=120, stretch=True, anchor="w")
        attach_tree_scrollbars(tree_wrap, self.tree)
        self.tree_enhancer = TreeviewEnhancer(self.tree, theme_manager=self._theme)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._on_select_proposal())

        # 4. Detail Preview + Approve/Reject Actions
        self.detail_text = tk.Text(self, height=5, wrap="word", font=("Consolas", 9), state="disabled")
        if self._theme is not None:
            self._theme.style_text_widget(self.detail_text)
        self.detail_text.pack(fill="x", pady=(6, 6))

        actions = ttk.Frame(self, style="Panel.TFrame")
        actions.pack(fill="x")
        self.btn_approve = ttk.Button(
            actions, text="\u2714 Approve Selected", style="Success.TButton", command=self.approve_selected,
            state="disabled",
        )
        self.btn_approve.pack(side="left", padx=(0, 6))
        self.btn_reject = ttk.Button(
            actions, text="\u2716 Reject Selected", style="Danger.TButton", command=self.reject_selected,
            state="disabled",
        )
        self.btn_reject.pack(side="left")
        self.btn_approve_gate = ttk.Button(
            actions,
            text="Approve Phase Gate",
            style="Accent.TButton",
            command=self.approve_phase_gate,
        )
        self.btn_approve_gate.pack(side="right")
        self.btn_approve_gate.configure(state="disabled")

    def _open_settings(self) -> None:
        if self._on_open_settings is not None:
            self._on_open_settings()

    def apply_theme(self) -> None:
        if self._theme is not None:
            self._theme.style_text_widget(self.detail_text)
            self._theme.style_text_widget(self.review_room_text)
            if hasattr(self, "tree_enhancer"):
                self.tree_enhancer.reapply_zebra_tags()

    def _log(self, message: str, level: str = "info") -> None:
        if self._on_log:
            self._on_log(message, level)

    def _resolve_bridge(self) -> Optional[ReviewLiveRequestBridge]:
        active = self._get_active_bridge()
        if active is not None:
            return active
        ws = self._get_workspace_dir()
        if ws is None or not ws.is_dir():
            return None
        orch_dir: Optional[Path] = None
        if self._get_orchestrator_dir is not None:
            try:
                orch_dir = self._get_orchestrator_dir()
            except Exception:
                orch_dir = None
        cfg = RuntimeConfig(workspace_dir=ws)
        target_orch = orch_dir or cfg.orchestrator_dir
        journal_dir = target_orch / "review_journal"
        journal = ActivityJournal(
            journal_dir,
            project_id=ws.name,
            run_id=self._latest_journal_run_id(journal_dir) or "uninitialized",
        )
        live_mgr = LiveRequestManager(cfg)
        return ReviewLiveRequestBridge.from_orchestrator_dir(
            target_orch,
            live_request_manager=live_mgr,
            journal=journal,
        )

    @staticmethod
    def _latest_journal_run_id(journal_dir: Path) -> Optional[str]:
        """Restore the newest persisted run ID exactly as the MCP service does."""
        activity_path = Path(journal_dir) / "activity.jsonl"
        if not activity_path.is_file():
            return None
        try:
            with activity_path.open("rb") as handle:
                handle.seek(max(0, activity_path.stat().st_size - 32768))
                lines = handle.read().decode("utf-8", errors="replace").splitlines()
            for line in reversed(lines[-200:]):
                try:
                    record = json.loads(line)
                except (ValueError, TypeError):
                    continue
                candidate = str(record.get("run_id") or "") if isinstance(record, dict) else ""
                if (
                    candidate
                    and len(candidate) <= 128
                    and candidate.replace("_", "").replace("-", "").replace(".", "").replace(":", "").isalnum()
                ):
                    return candidate
        except OSError:
            return None
        return None

    def _resolve_active_phase(self, bridge: ReviewLiveRequestBridge) -> int:
        if self._get_active_phase_id is not None:
            try:
                phase_id = self._get_active_phase_id()
                if phase_id is not None and int(phase_id) >= 1:
                    return int(phase_id)
            except Exception:
                pass
        orch_dir = bridge.review_room_dir.parent
        state = read_json_safe(orch_dir / "session_state.json", default={})
        if isinstance(state, dict):
            for key in ("current_phase_id", "active_phase_id"):
                val = state.get(key)
                if isinstance(val, int) and val >= 1:
                    return val
        return 1

    def _resolve_review_room_phase(self, bridge: ReviewLiveRequestBridge) -> Optional[int]:
        """Resolve the same active phase source used by the MCP service; never invent Phase 1."""
        if self._get_active_phase_id is not None:
            try:
                raw_phase = self._get_active_phase_id()
                if raw_phase is not None and int(raw_phase) >= 1:
                    return int(raw_phase)
            except Exception:
                pass
        workspace = self._get_workspace_dir()
        if workspace is None:
            return None
        try:
            cfg = RuntimeConfig(
                workspace_dir=workspace,
                state_storage=StateStorageConfig(
                    storage_mode="custom",
                    custom_state_dir=bridge.review_room_dir.parent,
                ),
            )
            plan = PhaseManager(cfg).load()
            if plan is not None and plan.active_phase_id is not None:
                return int(plan.active_phase_id)
        except Exception:
            pass
        return None

    def _read_review_room_board(self, bridge: ReviewLiveRequestBridge) -> Dict[str, Any]:
        """Read the isolated Review Room for the same project/run/phase shown by the MCP service."""
        state_dir = bridge.review_room_dir.parent
        policy_path = bridge.policy_path or (state_dir / "review_policy.json")
        policy = ReviewPolicy.load(policy_path)
        phase_id = self._resolve_review_room_phase(bridge)
        journal = bridge.journal
        journal_dir = getattr(journal, "journal_dir", None)
        disk_run_id = self._latest_journal_run_id(Path(journal_dir)) if journal_dir else None
        latest_seq = int(getattr(journal, "last_event_seq", 0) or 0)
        if disk_run_id:
            run_id = disk_run_id
        elif latest_seq <= 0:
            run_id = "uninitialized"
        else:
            run_id = str(journal.run_id or "uninitialized")
        room = ReviewRoom(
            bridge.review_room_dir,
            journal=journal,
            policy=policy,
            project_id=str(journal.project_id),
            run_id=run_id,
            phase_id=phase_id,
        )
        # The local desktop operator is the privileged viewer; ReviewRoom still
        # applies its sensitive-path policy and never exposes another actor's private messages.
        return room.get_board(SimpleNamespace(actor_id="admin"))

    def _set_review_room_text(self, text: str) -> None:
        self.review_room_text.configure(state="normal")
        self.review_room_text.delete("1.0", "end")
        if text:
            self.review_room_text.insert("1.0", text)
        self.review_room_text.configure(state="disabled")

    def update_review_room_from_board(
        self,
        board: Dict[str, Any],
        arbiter_board: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not board.get("ok"):
            status = str(board.get("error") or board.get("status") or "unavailable")
            self.var_review_room_summary.set(f"Review Room: unavailable · {status}")
            self._set_review_room_text("The Review Room could not be read for the active project/run/phase.")
            return

        required = list(board.get("required_independent_observers") or [])
        completed = list(board.get("completed_independent_observers") or [])
        pending = list(board.get("pending_independent_observers") or [
            actor for actor in required if actor not in set(completed)
        ])
        laya_tier = str(board.get("laya_tier") or "").strip().upper()
        not_selected = list(board.get("not_selected_for_phase") or [])
        waived = list(board.get("waived_observers") or [])
        hist_msg_count = int(board.get("historical_message_count") or 0)
        stage = str(board.get("review_stage") or "unknown")
        finding_count = int(board.get("finding_count") or 0)
        message_count = len(board.get("messages") or [])
        suggestions = list(board.get("suggestions") or [])
        suggestion_count = len(suggestions)
        promoted_ids = {
            str(fid)
            for fid in ((arbiter_board or {}).get("promoted_finding_ids") or [])
            if str(fid)
        }
        promoted_count = len({
            str(item.get("finding_id"))
            for item in suggestions
            if item.get("finding_id") and str(item.get("finding_id")) in promoted_ids
        })
        auto_delivered_count = sum(1 for item in suggestions if item.get("executor_delivery") is True)
        if suggestion_count:
            # Suggestions are records; promotions count distinct finding IDs.
            # Arbiter promotion history is project-wide, not scoped to this room/phase.
            suggestion_status = (
                f"({promoted_count} distinct finding(s) historically promoted via Arbiter; "
                f"{auto_delivered_count} suggestion record(s) auto-delivered)"
            )
        else:
            suggestion_status = "(none)"
        tier_suffix = f" · Laya: {laya_tier}" if laya_tier else ""
        not_sel_suffix = f" · Not in tier: {len(not_selected)}" if not_selected else ""
        waived_suffix = f" · Waived: {len(waived)}" if waived else ""
        if stage == "cross_review":
            stage_text = f"Cross-Review OPEN ({len(completed)}/{len(required)}){tier_suffix}{not_sel_suffix}{waived_suffix}"
        else:
            waiting = ", ".join(pending) if pending else "status unavailable"
            stage_text = f"Independent Review · {len(completed)}/{len(required)} complete{tier_suffix}{not_sel_suffix} · waiting: {waiting}"
        msg_hist_note = f" (+{hist_msg_count} prior-cycle)" if hist_msg_count else ""
        self.var_review_room_summary.set(
            f"Review Room: {stage_text} · Findings: {finding_count} · "
            f"Discussion messages: {message_count}{msg_hist_note} · Phase-3 Suggestions: {suggestion_count} {suggestion_status}"
        )

        scope_parts = [
            f"run={board.get('run_id') or 'uninitialized'}",
            f"phase={board.get('phase_id') if board.get('phase_id') is not None else 'none'}",
            f"room={board.get('room_id') or 'unavailable'}",
            f"digest={board.get('evidence_digest') or 'none'}",
        ]
        if laya_tier:
            scope_parts.append(f"laya_tier={laya_tier}")
        lines: List[str] = ["Scope: " + " · ".join(scope_parts)]
        if not_selected:
            lines.append("Not selected for this phase tier: " + ", ".join(not_selected))
        if waived:
            lines.append("Quorum-waived observers: " + ", ".join(waived))
        findings = list(board.get("findings") or [])
        messages = list(board.get("messages") or [])
        suggestions = list(board.get("suggestions") or [])
        if findings:
            lines.append("")
            lines.append("FINDINGS")
            for item in findings[-12:]:
                lines.append(
                    f"[{str(item.get('severity') or 'unknown').upper()}] "
                    f"{item.get('finding_id') or 'finding'} · {item.get('title') or '(untitled)'} "
                    f"· status={item.get('current_status') or item.get('status') or 'unknown'}"
                )
        if messages:
            lines.append("")
            lines.append("CROSS-REVIEW DISCUSSION")
            for item in messages[-12:]:
                scope = str(item.get("scope") or "private")
                actor = str(item.get("actor_id") or "unknown observer")
                body = str(item.get("message") or "")
                lines.append(f"[{scope}] {actor}: {body}")
        if suggestions:
            lines.append("")
            lines.append("LIVE REQUEST SUGGESTIONS · PHASE-3 RECORDS (ARBITER PROMOTION TRACKED SEPARATELY)")
            for item in suggestions[-8:]:
                lines.append(
                    f"{item.get('finding_id') or 'finding'} · "
                    f"{item.get('status') or 'suggestion_only_not_delivered'}: "
                    f"{item.get('requested_action') or '(no action text)'}"
                )
        if not findings and not messages and not suggestions:
            lines.append("")
            if stage != "cross_review":
                lines.append(
                    "No cross-review content is visible yet. Each required observer must submit an "
                    "independent completion before shared discussion and peer findings become visible."
                )
            else:
                lines.append("Cross-Review is open, but no visible findings, messages, or suggestions are recorded.")
        lines.append("")
        lines.append("Observer-authored content is untrusted review data; it is never an Executor instruction.")
        self._set_review_room_text("\n".join(lines))

    def _set_detail_text(self, text: str) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        if text:
            self.detail_text.insert("1.0", text)
        self.detail_text.configure(state="disabled")

    def _on_select_proposal(self) -> None:
        sel = self.tree.selection()
        if not sel:
            self._set_detail_text("")
            return
        values = self.tree.item(sel[0], "values")
        pid = str(values[0]) if values else ""
        item = self._proposals_by_id.get(pid)
        if not item:
            self._set_detail_text("")
            return
        lines: List[str] = [
            f"Proposal: {pid} | Status: {item.get('status')} | Reason: {item.get('reason')}",
        ]
        conflicts = item.get("conflict_reasons") or []
        if conflicts:
            lines.append("Conflicts: " + " ; ".join(str(c) for c in conflicts))
        prompt = str(item.get("prompt") or "").strip()
        if prompt:
            lines.append("")
            lines.append(prompt)
        self._set_detail_text("\n".join(lines))

    def update_from_board(self, board: Dict[str, Any]) -> None:
        pol = board.get("policy") or {}
        mode = str(pol.get("authority_mode") or "user_only")
        delivery = str(pol.get("delivery_policy") or "safe_tool_boundary")
        self.var_authority_mode.set(mode)
        self.var_delivery_policy.set(delivery)
        self.var_primary_owner.set(str(pol.get("primary_owner") or ""))
        self.var_fallback_owner.set(str(pol.get("fallback_owner") or ""))

        self._paused = bool(board.get("paused", False))
        self.btn_toggle_pause.configure(
            text="\u25b6 Resume Observers" if self._paused else "\u23f8 Pause Observers"
        )
        # Keep auto-refresh timer synchronized with external CLI pause/resume changes (RISK-04).
        if self._paused:
            cancel_fn = getattr(self, "_cancel_auto_refresh", None)
            if callable(cancel_fn):
                cancel_fn()
        else:
            sched_fn = getattr(self, "_schedule_auto_refresh", None)
            if callable(sched_fn):
                sched_fn()

        conflicts = list(board.get("needs_user_decision") or [])
        pending = list(board.get("pending_proposals") or [])
        in_flight = list(board.get("in_flight_observer_requests") or [])
        resolved_n = len(board.get("resolved_finding_ids") or [])
        stale_n = len(board.get("stale_finding_ids") or [])
        total_req = int(board.get("total_project_requests", 0))

        state_lbl = "PAUSED" if self._paused else "ACTIVE"
        self.var_summary.set(
            f"Mode: {mode} ({state_lbl}) · Sent (project total): {total_req} · In-Flight: {len(in_flight)} · "
            f"Pending: {len(pending)} · Conflicts: {len(conflicts)} · Resolved: {resolved_n} · Stale: {stale_n}"
        )

        for row in self.tree.get_children():
            self.tree.delete(row)
        self._proposals_by_id.clear()

        for item in conflicts + pending:
            pid = str(item.get("decision_id") or "")
            if not pid:
                continue
            self._proposals_by_id[pid] = dict(item)
            obs = ", ".join(item.get("observer_ids") or []) or "-"
            self.tree.insert(
                "",
                "end",
                values=(
                    pid,
                    str(item.get("status") or ""),
                    str(item.get("phase_id") or ""),
                    str(item.get("priority") or ""),
                    obs,
                    str(item.get("title") or ""),
                ),
            )
        if hasattr(self, "tree_enhancer"):
            self.tree_enhancer.reapply_zebra_tags()
        self._set_detail_text("")
        has_proposals = bool(conflicts or pending)
        executor_active = False
        try:
            executor_active = bool(self._get_active_executor_loop())
        except Exception:
            executor_active = False
        self.btn_approve.configure(state="normal" if has_proposals and executor_active else "disabled")
        self.btn_reject.configure(state="normal" if has_proposals else "disabled")

    def refresh_from_disk(self, preserve_view: bool = False) -> None:
        view_state: Optional[Dict[str, Any]] = None
        if preserve_view:
            try:
                selected = self.tree.selection()
                selected_values = self.tree.item(selected[0], "values") if selected else ()
                view_state = {
                    "selected_proposal_id": str(selected_values[0]) if selected_values else None,
                    "tree_y": self.tree.yview(),
                    "room_y": self.review_room_text.yview(),
                    "detail_y": self.detail_text.yview(),
                }
            except tk.TclError:
                view_state = None
        try:
            self._refresh_from_disk_impl()
        finally:
            if view_state is not None and not self._destroyed:
                def _restore_view() -> None:
                    try:
                        if self._destroyed or not self.winfo_exists():
                            return
                        wanted_id = view_state.get("selected_proposal_id")
                        if wanted_id:
                            for iid in self.tree.get_children():
                                values = self.tree.item(iid, "values")
                                if values and str(values[0]) == wanted_id:
                                    self.tree.selection_set(iid)
                                    self._on_select_proposal()
                                    break
                        tree_y = view_state.get("tree_y") or (0.0, 1.0)
                        room_y = view_state.get("room_y") or (0.0, 1.0)
                        detail_y = view_state.get("detail_y") or (0.0, 1.0)
                        self.tree.yview_moveto(float(tree_y[0]))
                        self.review_room_text.yview_moveto(float(room_y[0]))
                        self.detail_text.yview_moveto(float(detail_y[0]))
                    except (tk.TclError, TypeError, ValueError, IndexError):
                        pass
                # Refresh runs on Tk's UI thread; restore immediately to avoid
                # a blank detail-pane frame between clearing and selection recovery.
                _restore_view()

    def _refresh_from_disk_impl(self) -> None:
        bridge = self._resolve_bridge()
        if bridge is None:
            self.var_summary.set("Review Arbiter: Select a valid workspace first.")
            self.var_runner_summary.set("Observer Runner: disabled · Gate: off")
            self.var_review_room_summary.set("Review Room: select a valid workspace first.")
            self._set_review_room_text("")
            for row in self.tree.get_children():
                self.tree.delete(row)
            self._proposals_by_id.clear()
            self._set_detail_text("")
            self.btn_approve.configure(state="disabled")
            self.btn_reject.configure(state="disabled")
            return
        try:
            board = bridge.get_status_board()
            self.update_from_board(board)
            try:
                review_board = self._read_review_room_board(bridge)
                self.update_review_room_from_board(review_board, arbiter_board=board)
            except Exception as room_err:
                self.var_review_room_summary.set(f"Review Room: read error · {room_err}")
                self._set_review_room_text(
                    "Review Room status could not be loaded. The Arbiter Proposal Queue remains a separate data source."
                )
            self.load_observer_settings(bridge)
            runner = self._get_active_runner() if self._get_active_runner is not None else None
            runner_ready = False
            if runner is not None:
                get_status = getattr(runner, "get_status", None)
                if callable(get_status):
                    try:
                        runner_ready = bool((get_status() or {}).get("ready"))
                    except Exception:
                        runner_ready = False
                else:
                    try:
                        runner_ready = bool(runner.is_enabled())
                    except Exception:
                        runner_ready = False
            self.btn_run_review.configure(state="normal" if runner_ready else "disabled")
            gate = PhaseReviewGate(
                bridge.review_room_dir.parent,
                journal=bridge.journal,
                review_bridge=bridge,
            )
            self.btn_approve_gate.configure(
                state="normal"
                if gate.settings().get("mode") in ("manual", "pass_plus_lead_reviewer")
                else "disabled"
            )
        except Exception as err:
            self.var_summary.set(f"Review Arbiter Error: {err}")
            self.var_review_room_summary.set(f"Review Room: refresh error · {err}")
            self._set_review_room_text("The Review Room refresh did not complete.")

    def apply_policy(self) -> None:
        """Persist current policy StringVars (retained for programmatic/test callers)."""
        bridge = self._resolve_bridge()
        if bridge is None:
            messagebox.showerror("Workspace Required", "Select a valid Workspace folder first.", parent=self)
            return
        cur = bridge.arbiter.policy.to_dict()
        cur["authority_mode"] = self.var_authority_mode.get().strip() or "user_only"
        cur["delivery_policy"] = self.var_delivery_policy.get().strip() or "safe_tool_boundary"
        cur["primary_owner"] = self.var_primary_owner.get().strip() or None
        cur["fallback_owner"] = self.var_fallback_owner.get().strip() or None
        cur["policy_id"] = cur["authority_mode"]
        try:
            new_policy = ArbiterPolicy.from_dict(cur)
            updated = bridge.update_policy(new_policy, persist=True, actor_id="user")
            self.refresh_from_disk()
            self._log(
                f"[REVIEW] Authority policy updated -> mode={updated.authority_mode}, "
                f"delivery={updated.delivery_policy}",
                "info",
            )
        except Exception as err:
            messagebox.showerror("Invalid Authority Policy", str(err), parent=self)

    def load_observer_settings(self, bridge: ReviewLiveRequestBridge) -> None:
        target = bridge.policy_path or (bridge.review_room_dir.parent / "review_policy.json")
        raw = read_json_safe(target, default={})
        mar = raw.get("multi_agent_review", {}) if isinstance(raw, dict) else {}
        runner = mar.get("observer_runner", {}) if isinstance(mar, dict) else {}
        providers = runner.get("providers", {}) if isinstance(runner, dict) else {}
        gate = mar.get("review_gate", {}) if isinstance(mar, dict) else {}
        req = mar.get("required_independent_observers", []) if isinstance(mar, dict) else []

        enabled = bool(runner.get("enabled", False)) if isinstance(runner, dict) else False
        self.var_runner_enabled.set(enabled)
        mode = str(gate.get("mode") or "off") if isinstance(gate, dict) else "off"
        if mode not in (
            "off",
            "advisory",
            "required_findings_resolved",
            "required_owner_review",
            "manual",
            "pass_plus_lead_reviewer",
        ):
            mode = "off"
        self.var_review_gate_mode.set(mode)

        active_providers = [
            str(k) for k, v in providers.items() if isinstance(v, dict) and bool(v.get("enabled", False))
        ] if isinstance(providers, dict) else []
        req_count = len(req) if isinstance(req, list) else 0
        active_runner = self._get_active_runner() if self._get_active_runner is not None else None
        runtime = None
        if active_runner is not None:
            get_status = getattr(active_runner, "get_status", None)
            if callable(get_status):
                try:
                    runtime = get_status()
                except Exception as err:
                    runtime = {"status": "error", "last_error": str(err)}
        if runtime is None:
            runtime_label = "unavailable"
        else:
            runtime_status = str(runtime.get("status") or "unknown")
            runtime_labels = {
                "running": "running",
                "configured_not_started": "configured · not running",
                "disabled_by_policy": "disabled by policy",
                "missing_required_providers": "blocked · missing " + ", ".join(
                    str(item) for item in (runtime.get("missing_required_observers") or [])
                ),
                "error": "error · " + str(runtime.get("last_error") or "see diagnostics"),
                "configuration_error": "configuration error · " + str(runtime.get("last_error") or "see diagnostics"),
            }
            runtime_label = runtime_labels.get(runtime_status, runtime_status)
        policy_label = "enabled" if enabled else "disabled"
        prov_text = ", ".join(active_providers) if active_providers else "none"
        self.var_runner_summary.set(
            f"Observer Runner: policy {policy_label} · Runtime: {runtime_label} · "
            f"Providers: {len(active_providers)}/{req_count} ({prov_text}) · Gate: {mode}"
        )

    def toggle_pause(self) -> None:
        bridge = self._resolve_bridge()
        if bridge is None:
            messagebox.showerror("Workspace Required", "Select a valid Workspace folder first.", parent=self)
            return
        if self._paused:
            bridge.resume(actor_id="user")
            self._log("[REVIEW] Observer live requests RESUMED by user.", "info")
        else:
            bridge.pause(actor_id="user")
            self._log("[REVIEW] Observer live requests PAUSED by user.", "warning")
        self.refresh_from_disk()
        if self._paused:
            self._cancel_auto_refresh()
        else:
            self._schedule_auto_refresh()

    def evaluate_now(self) -> None:
        bridge = self._resolve_bridge()
        if bridge is None:
            messagebox.showerror("Workspace Required", "Select a valid Workspace folder first.", parent=self)
            return
        policy = getattr(getattr(bridge, "arbiter", None), "policy", None)
        authority_mode = str(getattr(policy, "authority_mode", "user_only") or "user_only")
        auto_delivery_modes = {
            "single_owner",
            "primary_with_fallback",
            "consensus",
            "coordinator_only",
        }
        try:
            executor_active = bool(self._get_active_executor_loop())
        except Exception:
            executor_active = False
        if authority_mode in auto_delivery_modes and not executor_active:
            messagebox.showinfo(
                "Executor Not Running",
                "The current Arbiter authority policy can automatically enqueue approved findings, "
                "but the Executor is not active. Evaluation was not run to prevent orphaned requests.",
                parent=self,
            )
            return
        phase_id = self._resolve_active_phase(bridge)
        try:
            res = bridge.evaluate_and_enqueue(phase_id=phase_id)
            arb = res.get("arbitration") or {}
            self.refresh_from_disk()
            self._log(
                f"[REVIEW] Evaluated Phase {phase_id}: groups={arb.get('merged_group_count')}, "
                f"enqueue={res.get('enqueue_status')}",
                "info",
            )
        except Exception as err:
            messagebox.showerror("Evaluation Error", str(err), parent=self)

    def approve_selected(self) -> None:
        try:
            executor_active = bool(self._get_active_executor_loop())
        except Exception:
            executor_active = False
        if not executor_active:
            messagebox.showinfo(
                "Executor Not Running",
                "This project run has completed or the Executor is no longer active. "
                "The proposal cannot be queued for delivery now. Start a new run or reopen "
                "the appropriate phase/session before approving follow-up work.",
                parent=self,
            )
            return
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Select a proposal or conflict row first.", parent=self)
            return
        pid = str(self.tree.item(sel[0], "values")[0])
        bridge = self._resolve_bridge()
        if bridge is None:
            return
        res = bridge.approve_proposal_and_enqueue(pid, approver_id="user")
        self.refresh_from_disk()
        if res.get("ok"):
            req = res.get("enqueued_request") or {}
            self._log(
                f"[REVIEW] Approved proposal '{pid}' -> queued live request '{req.get('request_id')}'.",
                "success",
            )
        else:
            messagebox.showwarning(
                "Proposal Not Approved",
                f"Could not approve '{pid}': {res.get('status')}",
                parent=self,
            )

    def run_observer_review_now(self) -> None:
        runner = self._get_active_runner() if self._get_active_runner is not None else None
        if runner is None:
            messagebox.showinfo(
                "Executor Not Available",
                "Start a LAPO project run first so the Observer Runner can use the active project journal.",
                parent=self,
            )
            return
        if not runner.is_enabled():
            messagebox.showwarning(
                "Observer Runner Disabled",
                "Open Settings -> Multi-Agent Review to enable at least one observer provider before running a review.",
                parent=self,
            )
            return
        bridge = self._resolve_bridge()
        if bridge is None:
            messagebox.showerror("Workspace Required", "Select a valid Workspace folder first.", parent=self)
            return
        phase_id = self._resolve_active_phase(bridge)
        self.btn_run_review.configure(state="disabled")
        self.var_runner_summary.set(f"Observer Runner: reviewing Phase {phase_id} ...")

        def worker() -> None:
            try:
                result = runner.run_phase(phase_id, reason="manual_gui_request", wait_lock=True)
                error = None
            except Exception as exc:
                result = {"ok": False, "status": "error"}
                error = str(exc)[:240]

            def finish() -> None:
                self.btn_run_review.configure(
                    state="normal" if runner.is_enabled() else "disabled"
                )
                if error:
                    self.var_runner_summary.set(f"Observer Runner: error — {error}")
                    self._log(f"[OBSERVER] Manual review failed: {error}", "warning")
                    return
                self.var_runner_summary.set(
                    f"Observer Runner: Phase {phase_id} — {result.get('status', 'unknown')}"
                )
                self._log(
                    f"[OBSERVER] Manual review Phase {phase_id}: status={result.get('status')}, "
                    f"evidence={result.get('evidence_count', 0)}.",
                    "success" if result.get("ok") else "warning",
                )
                self.refresh_from_disk()

            try:
                self.after(0, finish)
            except Exception:
                pass

        threading.Thread(target=worker, name="LAPO-ObserverManualReview", daemon=True).start()

    def approve_phase_gate(self) -> None:
        bridge = self._resolve_bridge()
        if bridge is None:
            messagebox.showerror("Workspace Required", "Select a valid Workspace folder first.", parent=self)
            return
        phase_id = self._resolve_active_phase(bridge)
        gate = PhaseReviewGate(
            bridge.review_room_dir.parent,
            journal=bridge.journal,
            review_bridge=bridge,
        )
        if gate.settings().get("mode") not in ("manual", "pass_plus_lead_reviewer"):
            messagebox.showinfo(
                "Approval Gate Disabled",
                "The Phase Review Gate is not configured in manual or pass_plus_lead_reviewer mode.",
                parent=self,
            )
            return
        approved = messagebox.askyesno(
            "Approve Phase Review Gate",
            f"Approve the current committed outputs for Phase {phase_id}?\n\n"
            "This approval is bound to the current file-revision fingerprint and will become stale "
            "if files in this phase change.",
            parent=self,
        )
        if not approved:
            return
        note = simpledialog.askstring(
            "Approval Note",
            "Optional note for the audit record:",
            initialvalue="manual_phase_review_approved",
            parent=self,
        )
        if note is None:
            return
        try:
            gate.approve_manual(phase_id, actor_id="user", note=note)
            self._log(
                f"[REVIEW GATE] Phase {phase_id} manually approved for current revision fingerprint.",
                "success",
            )
            messagebox.showinfo(
                "Phase Gate Approved",
                f"Phase {phase_id} review approval recorded. The next complete_phase attempt will re-check the fingerprint.",
                parent=self,
            )
        except Exception as err:
            messagebox.showerror("Approval Failed", str(err), parent=self)

    def reject_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Select a proposal or conflict row first.", parent=self)
            return
        pid = str(self.tree.item(sel[0], "values")[0])
        reason = simpledialog.askstring(
            "Reject Proposal",
            f"Rejection reason for '{pid}':",
            initialvalue="rejected_by_user",
            parent=self,
        )
        if reason is None:
            return
        bridge = self._resolve_bridge()
        if bridge is None:
            return
        try:
            ok = bridge.reject_proposal(pid, approver_id="user", reason=reason.strip() or "rejected_by_user")
        except Exception as err:
            # Refresh even when the observer journal write fails after Arbiter persistence.
            detail = str(err)
            try:
                self.refresh_from_disk()
            except Exception as refresh_err:
                detail = f"{detail}\n\nThe proposal queue could not be refreshed: {refresh_err}"
            messagebox.showerror(
                "Rejection Audit Warning",
                detail,
                parent=self,
            )
            return
        self.refresh_from_disk()
        if ok:
            self._log(f"[REVIEW] Rejected proposal '{pid}'.", "warning")
        else:
            messagebox.showwarning("Not Found", f"Proposal '{pid}' was no longer pending.", parent=self)
