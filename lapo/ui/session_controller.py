"""
Async model discovery, live request publishing, thread-safe approval dialog bridges,
checkpoint-aware Recover / Resume picker, orchestrator worker launching, and EventBus
polling for `LapoMainWindow`.
"""
from __future__ import annotations
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Dict, List, Optional, Tuple
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import RuntimeConfig
from lapo.core.backup_manager import BackupManager, SnapshotRecord
from lapo.core.live_request_manager import publish_live_request_file
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.phase_manager import compute_plan_id
from lapo.core.recovery_manager import RecoveryManager
from lapo.core.terminal_runner import TerminalApprovalRequest
from lapo.events import EventType
from lapo.models import (
    ModelAvailability,
    ModelInfo,
    PhaseDefinition,
    VerificationSuiteResult,
    read_json_safe,
)
from lapo.ui.dialogs import FinalReviewDialog, ManualApprovalDialog, RecoveryDialog
from lapo.ui.terminal_approval_dialog import TerminalApprovalDialog
from lapo.ui.treeview_helpers import TreeviewEnhancer, attach_tree_scrollbars
from lapo.ui.window_focus import center_window_safely, focus_modal_window, restore_root_for_modal
def fetch_models_async(win: Any, preferred_model_id: Optional[str] = None) -> None:
    url = win.var_api_url.get().strip()
    key = win.var_api_key.get().strip()
    if not url:
        messagebox.showerror("Invalid URL", "Please enter an API Base URL (e.g. http://127.0.0.1:47831/v1).")
        return
    p1 = win._settings_state.get("primary_proxy")
    p2 = win._settings_state.get("fallback_proxy")
    via_proxy = bool(win._settings_state.get("route_api_via_proxy", False))
    win._persist_user_settings()
    win.var_conn_status.set(f"Querying {url}/models ...")
    win.btn_fetch.configure(state="disabled")
    def _worker() -> None:
        try:
            tmp_cfg = RuntimeConfig(
                workspace_dir=Path.cwd(),
                api_base_url=url,
                api_key=key,
                primary_proxy=p1,
                fallback_proxy=p2,
                route_api_via_proxy=via_proxy,
            )
            adapter = StrataAdapter(tmp_cfg)
            models, err = adapter.discover_models()
            route_note = adapter.api_route_summary
            win.root.after(0, lambda: win._apply_discovered_models(models, err, preferred_model_id, route_note))
        except Exception as exc:
            err_msg = str(exc)
            win.root.after(0, lambda m=err_msg: win._apply_discovered_models([], m, preferred_model_id, ""))
    threading.Thread(target=_worker, name="LAPO-ModelDiscovery", daemon=True).start()
def apply_discovered_models(
    win: Any,
    models: List[ModelInfo],
    error: Optional[str],
    preferred_model_id: Optional[str],
    route_note: str = "",
) -> None:
    win.btn_fetch.configure(state="disabled" if win._is_execution_active() else "normal")
    win._discovered_models.clear()
    labels: List[str] = []
    for m in models:
        lbl = m.display_label
        win._discovered_models[lbl] = m
        labels.append(lbl)
    win.combo_models.configure(values=labels)
    if labels:
        chosen_idx = 0
        if preferred_model_id:
            for i, lbl in enumerate(labels):
                if win._discovered_models[lbl].id == preferred_model_id:
                    chosen_idx = i
                    break
        win.combo_models.current(chosen_idx)
        active_count = sum(1 for m in models if m.availability != ModelAvailability.INSTALLED_NOT_LOADED)
        status = f"{active_count} active / {len(models)} total"
        if route_note:
            status += f" [{route_note}]"
        if error:
            status += f" (note: {error[:60]})"
        win.var_conn_status.set(status[:95])
        win.monitor.append_activity(f"[MODELS] {status}", "success" if not error else "warning")
    else:
        win.var_model_display.set("")
        msg = f"Unreachable: {error or 'empty list'}"
        win.var_conn_status.set(msg[:95])
        win.monitor.append_activity(f"[MODELS] {msg}", "warning")
def send_live_request(win: Any) -> None:
    ws = win._get_workspace_path_safe()
    if ws is None or not ws.is_dir():
        messagebox.showerror("Workspace Required", "Select a valid Workspace directory first.", parent=win.root)
        return
    prompt = win.live_prompt_text.get("1.0", "end-1c").strip()
    if not prompt:
        messagebox.showwarning("Empty Request", "Enter an instruction before sending.", parent=win.root)
        return
    phase_target = win.var_live_phase.get().strip() or "active"
    try:
        req = publish_live_request_file(workspace_dir=ws, prompt=prompt, phase=phase_target)
        win.live_prompt_text.delete("1.0", "end")
        win.monitor.append_activity(
            f"[LIVE REQUEST SENT] id={req.request_id} (phase={req.phase}) written to user_request.json",
            "warning",
        )
    except Exception as err:
        messagebox.showerror("Live Request Error", str(err), parent=win.root)
def bridge_manual_approval(
    win: Any,
    phase: PhaseDefinition,
    suite: VerificationSuiteResult,
) -> Tuple[bool, str]:
    done = threading.Event()
    holder: Dict[str, Tuple[bool, str]] = {"res": (False, "Canceled")}
    def _open() -> None:
        if win._closing or not win.root.winfo_exists():
            done.set()
            return
        restore_root_for_modal(win.root)
        dlg = ManualApprovalDialog(win.root, win.theme, phase, suite)
        focus_modal_window(dlg)
        win.root.wait_window(dlg)
        holder["res"] = dlg.result
        done.set()
    win.root.after(0, _open)
    done.wait()
    return holder["res"]
def bridge_final_review(win: Any, report_dict: Dict[str, Any], report_md: str) -> Tuple[bool, bool]:
    """Open one non-modal final report and always release the waiting worker."""
    done = threading.Event()
    holder: Dict[str, Tuple[bool, bool]] = {"res": (False, False)}
    pending_event = getattr(win, "_final_review_done_event", None)
    if pending_event is not None and not pending_event.is_set():
        # A final-review worker is already waiting; do not overwrite its shutdown handle.
        return holder["res"]
    # Let the main-window shutdown path release the worker even if Tk cancels
    # a scheduled callback before it begins executing.
    win._final_review_done_event = done

    def _open() -> None:
        dlg = None
        try:
            if win._closing or not win.root.winfo_exists():
                return

            existing = getattr(win, "_final_review_dialog", None)
            if existing is not None:
                try:
                    if existing.winfo_exists():
                        # A concurrent final-review request must not reuse stale report
                        # contents or start a second wait_window() on the same Toplevel.
                        return
                except tk.TclError:
                    pass
                win._final_review_dialog = None

            dlg = FinalReviewDialog(win.root, win.theme, report_dict, report_md)
            win._final_review_dialog = dlg

            # wait_window keeps the worker's result contract but does not grab input.
            win.root.wait_window(dlg)
            if not win._closing:
                holder["res"] = dlg.result
        except (tk.TclError, RuntimeError):
            # GUI teardown or a destroyed Tcl interpreter is a fail-closed rejection.
            holder["res"] = (False, False)
        finally:
            if dlg is not None and getattr(win, "_final_review_dialog", None) is dlg:
                win._final_review_dialog = None
            done.set()
            if getattr(win, "_final_review_done_event", None) is done:
                win._final_review_done_event = None

    try:
        win.root.after(0, _open)
    except (tk.TclError, RuntimeError):
        # The root may already be in teardown before the callback is scheduled.
        done.set()
        if getattr(win, "_final_review_done_event", None) is done:
            win._final_review_done_event = None
    done.wait()
    return holder["res"]
def bridge_terminal_approval(win: Any, request: TerminalApprovalRequest) -> Tuple[bool, str]:
    """Thread-safe fail-closed bridge to TerminalApprovalDialog for `approved_full_access`."""
    done = threading.Event()
    holder: Dict[str, Tuple[bool, str]] = {"res": (False, "Denied (GUI closing)")}
    def _open() -> None:
        if win._closing or not win.root.winfo_exists():
            done.set()
            return
        restore_root_for_modal(win.root)
        dlg = TerminalApprovalDialog(win.root, win.theme, request)
        focus_modal_window(dlg)
        win.root.wait_window(dlg)
        holder["res"] = dlg.result
        done.set()
    win.root.after(0, _open)
    done.wait()
    return holder["res"]
def prompt_incomplete_restore_recovery(win: Any, reason: str) -> None:
    if messagebox.askyesno(
        "Incomplete Rollback Detected",
        f"{reason}\n\nOpen the Backup Manager window now to recover?",
        icon=messagebox.WARNING,
        parent=win.root,
    ):
        win.open_rollback_dialog()
def start_execution(win: Any) -> None:
    if win._worker_thread and win._worker_thread.is_alive():
        return
    if not win.phase_editor.is_plan_locked:
        messagebox.showinfo(
            "Finish Phases First",
            "Please click 'Finish Phases Input' in the Phase Builder to lock your phase plan before starting.",
            parent=win.root,
        )
        return
    try:
        cfg = win._build_runtime_config(require_model=True)
    except Exception as err:
        messagebox.showerror("Configuration Error", str(err), parent=win.root)
        return
    phases = win.phase_editor.get_phases()
    temp_defs = [
        PhaseDefinition(
            id=i + 1,
            name=p["name"],
            prompt=p["prompt"],
            verification_commands=p.get("verification_commands", []),
        )
        for i, p in enumerate(phases)
    ]
    expected_plan_id = compute_plan_id(temp_defs)
    recovery = RecoveryManager(cfg)
    insp = recovery.inspect_workspace(expected_plan_id=expected_plan_id)
    if insp.incomplete_restore is not None:
        prompt_incomplete_restore_recovery(win, insp.reason)
        return
    resume_mode = False
    if insp.has_existing_session:
        dlg = RecoveryDialog(win.root, win.theme, insp)
        win.root.wait_window(dlg)
        if dlg.choice == "cancel":
            return
        if dlg.choice == "resume":
            resume_mode = True
        elif dlg.choice == "fresh":
            archived = recovery.archive_previous_session()
            win.monitor.append_activity(f"[RECOVERY] Archived previous session to {archived}", "warning")
    launch_orchestrator_thread(win, cfg, phases=None if resume_mode else phases, resume=resume_mode)
def _prompt_resume_source(
    win: Any,
    can_resume_current: bool,
    current_reason: str,
    snapshots: List[SnapshotRecord],
) -> Optional[str]:
    """
    Scrollable checkpoint picker for Recover / Resume.
    Returns "__CURRENT__" for current workspace, a snapshot_id, or None if canceled.
    """
    try:
        root_state = str(win.root.state()).lower()
    except Exception:
        root_state = "normal"
    if root_state in ("iconic", "withdrawn"):
        restore_root_for_modal(win.root)
    dlg = tk.Toplevel(win.root)
    dlg.title("LAPO \u2014 Recover / Resume Point")
    win.theme.style_toplevel(dlg)
    dlg.geometry("840x480")
    dlg.minsize(680, 360)
    chosen: Dict[str, Optional[str]] = {"value": None}
    selectable_ids: set[str] = set()
    footer = ttk.Frame(dlg, padding=(12, 8, 12, 10))
    footer.pack(side="bottom", fill="x")
    ttk.Separator(dlg, orient="horizontal").pack(side="bottom", fill="x")
    ttk.Label(
        footer,
        text="Tip: Picking a backup restores it (with automatic pre_rollback safety) and resumes immediately.",
        style="BgMuted.TLabel",
    ).pack(side="left")
    ttk.Button(footer, text="Cancel", command=dlg.destroy).pack(side="right")
    btn_go = ttk.Button(footer, text="\u25b6 Resume Selected", style="Success.TButton", state="disabled")
    btn_go.pack(side="right", padx=(0, 8))
    header = ttk.Frame(dlg, padding=(12, 10, 12, 4))
    header.pack(side="top", fill="x")
    ttk.Label(header, text="Choose Session Recovery / Resume Point", style="Title.TLabel").pack(anchor="w")
    ttk.Label(
        header,
        text="Resume from the current workspace or restore a saved checkpoint (e.g. Latest Active [Stop & Save]):",
        style="BgMuted.TLabel",
    ).pack(anchor="w", pady=(2, 0))
    body = ttk.Frame(dlg, padding=(12, 6, 12, 6))
    body.pack(fill="both", expand=True)
    cols = ("source", "phase", "when", "status", "detail")
    tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="browse", height=12)
    tree.heading("source", text="Checkpoint Type")
    tree.heading("phase", text="Target")
    tree.heading("when", text="Date / Time")
    tree.heading("status", text="State")
    tree.heading("detail", text="Backup ID / Note")
    tree.column("source", width=190, minwidth=120, stretch=False, anchor="w")
    tree.column("phase", width=80, minwidth=65, stretch=False, anchor="center")
    tree.column("when", width=140, minwidth=110, stretch=False, anchor="center")
    tree.column("status", width=110, minwidth=85, stretch=False, anchor="center")
    tree.column("detail", width=300, minwidth=150, stretch=True, anchor="w")
    attach_tree_scrollbars(body, tree)
    enhancer = TreeviewEnhancer(tree, theme_manager=win.theme)
    cur_state = "Resumable" if can_resume_current else "Not Resumable"
    tree.insert(
        "",
        "end",
        iid="__CURRENT__",
        values=("Current Workspace", "Active", "Now", cur_state, current_reason),
    )
    if can_resume_current:
        selectable_ids.add("__CURRENT__")
    stop_saves = [s for s in snapshots if s.kind == "stop_save"]
    others = [s for s in snapshots if s.kind != "stop_save"]
    for rec in stop_saves + others:
        target_p = rec.active_phase_id or rec.phase_id
        src_lbl = "Latest Active [Stop & Save]" if rec.kind == "stop_save" else rec.kind
        state_lbl = "Finished" if rec.session_finished else "Resumable"
        detail = f"{rec.snapshot_id} \u2014 {rec.note}" if rec.note else rec.snapshot_id
        tree.insert(
            "",
            "end",
            iid=rec.snapshot_id,
            values=(src_lbl, f"Phase {target_p}", f"{rec.date_str} {rec.time_str}".strip(), state_lbl, detail),
        )
        if not rec.session_finished:
            selectable_ids.add(rec.snapshot_id)
    enhancer.reapply_zebra_tags()
    def _on_select(_evt: object = None) -> None:
        sel = tree.selection()
        ok = bool(sel and sel[0] in selectable_ids)
        btn_go.configure(state="normal" if ok else "disabled")
    def _confirm(evt: Optional[tk.Event] = None) -> None:
        if evt is not None:
            region = tree.identify_region(evt.x, evt.y)
            if region in ("heading", "separator"):
                return
        sel = tree.selection()
        if sel and sel[0] in selectable_ids:
            chosen["value"] = sel[0]
            dlg.destroy()
    btn_go.configure(command=lambda: _confirm(None))
    tree.bind("<<TreeviewSelect>>", _on_select)
    tree.bind("<Double-1>", _confirm)
    if "__CURRENT__" in selectable_ids:
        tree.selection_set("__CURRENT__")
        _on_select()
    else:
        for iid in tree.get_children(""):
            if iid in selectable_ids:
                tree.selection_set(iid)
                _on_select()
                break
    dlg.bind("<Escape>", lambda _e: dlg.destroy())
    center_window_safely(dlg, win.root, 840, 480)
    focus_modal_window(dlg)
    win.root.wait_window(dlg)
    return chosen["value"]
def resume_saved_session(win: Any, skip_source_picker: bool = False) -> None:
    if win._worker_thread and win._worker_thread.is_alive():
        return
    try:
        cfg = win._build_runtime_config(require_model=True)
    except Exception as err:
        messagebox.showerror("Configuration Error", str(err), parent=win.root)
        return
    recovery = RecoveryManager(cfg)
    insp = recovery.inspect_workspace()
    if insp.incomplete_restore is not None:
        prompt_incomplete_restore_recovery(win, insp.reason)
        return
    if not skip_source_picker:
        bkp_mgr = BackupManager(cfg)
        snapshots = bkp_mgr.list_snapshots()
        resumable_snaps = [s for s in snapshots if not s.session_finished]
        if snapshots and (resumable_snaps or insp.can_resume):
            picked = _prompt_resume_source(win, insp.can_resume, insp.reason, snapshots)
            if picked is None:
                return
            if picked != "__CURRENT__":
                try:
                    outcome = bkp_mgr.restore_snapshot(
                        picked,
                        delete_new_files=True,
                        create_pre_rollback=True,
                    )
                    win._on_rollback_completed(outcome)
                except Exception as err:
                    messagebox.showerror("Restore Before Resume Failed", str(err), parent=win.root)
                    return
                insp = recovery.inspect_workspace()
    if not insp.can_resume:
        messagebox.showinfo("No Resumable Session", insp.reason, parent=win.root)
        return
    saved_plan = read_json_safe(cfg.plan_file)
    if isinstance(saved_plan, dict) and isinstance(saved_plan.get("phases"), list):
        win.phase_editor.set_phases(saved_plan["phases"], locked=True)
    launch_orchestrator_thread(win, cfg, phases=None, resume=True)
def launch_orchestrator_thread(
    win: Any,
    cfg: RuntimeConfig,
    phases: Optional[List[Dict[str, Any]]],
    resume: bool,
) -> None:
    win._persist_user_settings()
    try:
        cfg.save_project_settings()
    except Exception:
        pass
    win._set_running_ui_state(True)
    win._set_status_text("Status: Running...")
    win._orchestrator = ProjectOrchestrator(
        config=cfg,
        event_bus=win._event_bus,
        approval_callback=win._bridge_manual_approval,
        final_review_callback=win._bridge_final_review,
        terminal_approval_callback=win._bridge_terminal_approval,
    )
    def _worker() -> None:
        try:
            assert win._orchestrator is not None
            win._orchestrator.run(raw_phases=phases, resume=resume)
        except Exception as exc:
            win._event_bus.emit(EventType.ERROR, f"Fatal error: {exc}", level="error")
        finally:
            if not getattr(win, "_closing", False):
                try:
                    win.root.after(0, lambda: win._set_running_ui_state(False))
                except (tk.TclError, RuntimeError):
                    pass
    win._worker_thread = threading.Thread(target=_worker, name="LAPO-OrchestratorWorker", daemon=True)
    win._worker_thread.start()
def poll_events(win: Any) -> None:
    events = win._event_bus.drain(max_items=250)
    if events:
        thinking_buf: List[str] = []
        output_buf: List[str] = []
        for evt in events:
            if evt.type == EventType.THINKING_DELTA:
                thinking_buf.append(evt.message)
            elif evt.type == EventType.CONTENT_DELTA:
                output_buf.append(evt.message)
            elif evt.type == EventType.CONTEXT_UPDATE:
                pct = float(evt.data.get("trigger_progress_pct", 0.0))
                win.monitor.update_context_display(evt.message, pct)
                win.monitor.append_activity(evt.message, "info")
            elif evt.type == EventType.COMPACTION_STARTED:
                win._set_status_text("Status: Compacting Context...")
                win.monitor.append_activity(evt.message, "warning")
            elif evt.type == EventType.COMPACTION_COMPLETED:
                pid = evt.data.get("phase_id", "?")
                win._set_status_text(f"Status: Context Reset -> Phase {pid}...")
                win.monitor.append_activity(evt.message, "success")
            elif evt.type == EventType.TERMINAL_APPROVAL_REQUIRED:
                win._set_status_text("Status: Awaiting Terminal Approval...")
                win.monitor.append_activity(evt.message, "warning")
            elif evt.type == EventType.TERMINAL_EXECUTED:
                win.monitor.append_activity(evt.message, evt.level)
            elif evt.type == EventType.ERROR:
                win._set_status_text("Status: STOPPED WITH ERROR (check Activity)")
                win.monitor.append_activity(evt.message, "error")
            elif evt.type == EventType.STATUS:
                win._set_status_text(f"Status: {evt.message}")
                win.monitor.append_activity(f"[STATUS] {evt.message}", evt.level)
            elif evt.type == EventType.PHASE_CHANGED:
                active_id = evt.data.get("active_phase_id")
                total = evt.data.get("total_phases") or len(win.phase_editor.get_phases())
                if evt.data.get("finished"):
                    win.var_phase_progress.set(f"Phase: {total}/{total} (Done)")
                    win.phase_editor.highlight_active_phase(None)
                elif active_id:
                    win.var_phase_progress.set(f"Phase: {active_id}/{total}")
                    win.phase_editor.highlight_active_phase(int(active_id))
                win.monitor.append_activity(evt.message, evt.level)
            elif evt.type == EventType.LOCK_UPDATED:
                win.lock_panel.refresh_from_disk()
                if hasattr(win, "executor_requests_panel"):
                    win.executor_requests_panel.refresh_from_disk()
                win.monitor.append_activity(evt.message, evt.level)
            elif evt.type == EventType.EXECUTOR_REQUEST_UPDATED:
                if hasattr(win, "executor_requests_panel"):
                    win.executor_requests_panel.refresh_from_disk()
                win.monitor.append_activity(evt.message, evt.level)
            elif evt.type == EventType.BACKUP_CREATED:
                win.monitor.append_activity(evt.message, evt.level)
            elif evt.type == EventType.BACKUP_WARNING:
                win.monitor.append_activity(evt.message, "warning")
            elif evt.type == EventType.SESSION_COMPLETED:
                win._set_status_text(f"Status: {evt.message}")
                win.monitor.append_activity(f"[DONE] {evt.message}", evt.level)
                win.lock_panel.refresh_from_disk()
                review_panel = getattr(win, "review_panel", None)
                if review_panel is not None:
                    try:
                        review_panel.refresh_from_disk(preserve_view=True)
                    except Exception:
                        pass
            else:
                win.monitor.append_activity(evt.message, evt.level)
        if thinking_buf:
            win.monitor.append_thinking("".join(thinking_buf))
        if output_buf:
            win.monitor.append_output("".join(output_buf))
    sync_fn = getattr(win, "_sync_pause_resume_buttons", None)
    if callable(sync_fn):
        sync_fn()
    win.root.after(50, win._poll_events)