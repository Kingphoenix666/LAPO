"""
Session lifecycle helpers for `ProjectOrchestrator`:
fresh phase handoff construction, crash-resume message preparation, live request
injection, in-stream compaction arming, and final session report generation.
"""

from __future__ import annotations

from lapo.core.multimodal import append_text_to_message_content

from typing import Any, Dict, List, Optional

from lapo.config import format_token_count
from lapo.core.compaction_manager import (
    build_in_stream_compaction_signal,
    build_workspace_ast_map,
)
from lapo.events import EventType
from lapo.models import atomic_write_json, atomic_write_text
from lapo.models import utc_now_iso


def _collect_handoff_intelligence(orch: Any, locked_files: List[Dict[str, Any]]) -> Dict[str, Any]:
    plan = getattr(orch.phase_manager, "plan", None)
    active = orch.phase_manager.get_active_phase()
    remaining_after = (
        [p.id for p in plan.phases if p.id not in plan.completed_phase_ids and p.id != active.id]
        if plan is not None
        else []
    )
    is_final = len(remaining_after) == 0
    runtime_caps = {
        "model": getattr(orch.config, "model_name", ""),
        "vision": getattr(orch.adapter, "vision_capability", "unknown"),
        "vision_source": getattr(orch.adapter, "vision_source", None),
        "phase_verification_mode": "final_full_regression" if is_final else "intermediate_targeted",
    }
    test_inv = (
        orch.verification_manager.get_test_inventory(locked_files=locked_files)
        if hasattr(orch.verification_manager, "get_test_inventory")
        else None
    )
    ve_store = getattr(orch, "visual_evidence_store", None)
    visual_ev = ve_store.list_entries() if ve_store is not None else []
    unverified_vis = list(getattr(orch, "_unverified_visual_tasks", []))
    return {
        "runtime_capabilities": runtime_caps,
        "test_inventory": test_inv,
        "visual_evidence": visual_ev,
        "unverified_visual_tasks": unverified_vis,
    }
def build_fresh_phase_messages(
    orch: Any,
    continuation_report: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    active = orch.phase_manager.get_active_phase()
    machine_state = orch.verification_manager.build_machine_verified_snapshot()
    if getattr(orch.config, "inject_ast_map_on_compaction", True):
        locked_paths = {d["path"] for d in orch.lock_manager.list_locks_dicts() if d.get("path")}
        ast_map = build_workspace_ast_map(orch.config.workspace_dir, locked_paths=locked_paths)
        if ast_map:
            machine_state["python_ast_map"] = ast_map
    review_bridge = getattr(orch, "review_bridge", None)
    if review_bridge is not None:
        try:
            review_bridge.revalidate_in_flight_requests(active_phase_id=active.id)
        except Exception:
            pass
    pending_dicts = [
        r.to_dict() for r in orch.live_request_manager.pop_undelivered_for_phase(active.id, boundary="phase_start")
    ]

    locked_dicts = orch.lock_manager.list_locks_dicts()
    intel = _collect_handoff_intelligence(orch, locked_dicts)
    handoff = orch.phase_manager.build_phase_handoff_message(
        machine_state=machine_state,
        locked_files=locked_dicts,
        pending_requests=pending_dicts,
        repair_queue=orch.lock_manager.list_repair_queue_dicts(),
        continuation_report=continuation_report,
        test_inventory=intel["test_inventory"],
        runtime_capabilities=intel["runtime_capabilities"],
        visual_evidence=intel["visual_evidence"],
        unverified_visual_tasks=intel["unverified_visual_tasks"],
    )
    handoff = (
        handoff.rstrip()
        + "\n\n[ACTIVE TASK — START IMMEDIATELY]\n"
        + f"You are actively executing Phase {active.id}: '{active.name}'. "
        + "Do NOT pause or wait for another user prompt — begin executing workspace tools for this phase immediately."
    )
    msgs = [
        {"role": "system", "content": orch._system_prompt},
        {"role": "user", "content": handoff},
    ]

    plan = orch.phase_manager.plan
    assert plan is not None
    orch.recovery_manager.save_state(
        {
            "timestamp": utc_now_iso(),
            "plan_id": plan.plan_id,
            "active_phase_id": active.id,
            "active_phase_name": active.name,
            "machine_verified": machine_state,
            "continuation_report": continuation_report or {},
        }
    )
    orch.recovery_manager.save_journal(msgs)
    orch.context_manager.reset_tracking()
    return msgs


def init_session_messages(orch: Any, resume: bool) -> None:
    saved_journal = orch.recovery_manager.load_journal() if resume else None
    if saved_journal is None:
        orch._messages = orch._build_fresh_phase_messages()
        return

    orch._messages = saved_journal
    active = orch.phase_manager.get_active_phase()
    orch.lock_manager.reset_session_reads()
    orch.live_request_manager.reset_delivery_flags_for_phase(active.id)
    locked_dicts = orch.lock_manager.list_locks_dicts()
    intel = _collect_handoff_intelligence(orch, locked_dicts)
    handoff = orch.phase_manager.build_phase_handoff_message(
        machine_state=orch.verification_manager.build_machine_verified_snapshot(),
        locked_files=locked_dicts,
        pending_requests=[r.to_dict() for r in orch.live_request_manager.pop_undelivered_for_phase(active.id)],
        repair_queue=orch.lock_manager.list_repair_queue_dicts(),
        test_inventory=intel["test_inventory"],
        runtime_capabilities=intel["runtime_capabilities"],
        visual_evidence=intel["visual_evidence"],
        unverified_visual_tasks=intel["unverified_visual_tasks"],
    )
    resume_block = (
        f"[SESSION RESUMED]\n{handoff}\n\n"
        f"[ACTIVE TASK — RESUME IMMEDIATELY]\n"
        f"You are actively executing Phase {active.id}: '{active.name}'. "
        "Do NOT pause or wait for another user prompt — resume tool execution immediately."
    )
    if orch._messages and orch._messages[-1].get("role") == "user":
        append_text_to_message_content(orch._messages[-1], resume_block, rstrip_existing=True, sep="\n\n")
    else:
        orch._messages.append({"role": "user", "content": resume_block})
    orch.recovery_manager.save_journal(orch._messages)
    orch.events.emit(
        EventType.LOG,
        f"[ORCHESTRATOR] Resumed session on Phase {active.id}: {active.name} ({len(orch._messages)} messages).",
        level="success",
    )


def inject_live_requests_if_any(
    orch: Any,
    messages: List[Dict[str, Any]],
    *,
    boundary: str = "safe_tool_boundary",
) -> None:
    active = orch.phase_manager.get_active_phase()
    review_bridge = getattr(orch, "review_bridge", None)
    if review_bridge is not None:
        try:
            plan = getattr(orch.phase_manager, "plan", None)
            review_bridge.evaluate_and_enqueue(
                phase_id=active.id,
                run_id=getattr(plan, "plan_id", None) if plan is not None else None,
            )
        except Exception:
            pass
    incoming = orch.live_request_manager.pop_undelivered_for_phase(active.id, boundary=boundary)
    if not incoming:
        return
    lines = [
        "========================================================================",
        f"[LIVE REQUEST(S) FOR ACTIVE PHASE {active.id}]",
        "Address these instructions before calling `complete_phase`, and include each "
        "`request_id` in `resolved_request_ids`:",
    ]
    for req in incoming:
        if getattr(req, "origin_type", "user") != "user":
            fids = ",".join(getattr(req, "finding_ids", []) or [])
            prio = getattr(req, "priority", "medium")
            actor = getattr(req, "origin_actor_id", None) or "arbiter"
            lines.append(
                f"- request_id: `{req.request_id}` | origin: `{req.origin_type}` ({actor}) "
                f"| priority: `{prio}` | findings: `{fids}`\n  prompt: {req.prompt}"
            )
        else:
            lines.append(f"- request_id: `{req.request_id}` | prompt: {req.prompt}")
    lines.append("========================================================================")
    messages.append({"role": "user", "content": "\n".join(lines)})
    orch.recovery_manager.save_journal(messages)


def arm_in_stream_compaction(orch: Any, active_tokens: int, origin: str) -> None:
    active_phase = orch.phase_manager.get_active_phase()
    trigger = orch.context_manager.compaction_trigger
    pct = (active_tokens / float(max(1, trigger))) * 100.0
    signal = build_in_stream_compaction_signal(active_phase, active_tokens, trigger)

    orch.tools.compaction_lock = True
    orch.tools.compaction_signal_text = signal

    if orch._messages and orch._messages[-1].get("role") in ("tool", "user"):
        append_text_to_message_content(orch._messages[-1], signal)
    else:
        orch._messages.append({"role": "user", "content": signal})

    orch.events.emit(
        EventType.COMPACTION_STARTED,
        (
            "====================================================================\n"
            f"[ORCHESTRATOR] >>> IN-STREAM COMPACTION TRIGGERED ({origin})!\n"
            f"Active Context: {format_token_count(active_tokens)} >= Trigger "
            f"{format_token_count(trigger)} ({pct:.1f}%).\n"
            f"Tools LOCKED. Requesting continuation summary JSON from model before resetting context to 0 "
            f"(staying in Phase {active_phase.id}: {active_phase.name})...\n"
            "===================================================================="
        ),
        data={"active_tokens": active_tokens, "trigger_tokens": trigger, "phase_id": active_phase.id},
        level="warning",
    )


def finalize_session_reports(orch: Any) -> Dict[str, Any]:
    end_metrics = orch.adapter.fetch_strata_metrics()
    try:
        open_pid = getattr(orch.usage_ledger, "open_phase_telemetry_id", None)
        if open_pid is not None and orch.phase_manager.plan is not None:
            p_obj = orch.phase_manager.plan.get_phase(open_pid)
            p_status = "completed" if orch._project_finished else "stopped"
            orch.usage_ledger.end_phase_telemetry(
                open_pid,
                p_obj.name if p_obj else f"Phase {open_pid}",
                p_status,
                end_metrics,
            )
    except Exception:
        pass
    orch.usage_ledger.record_strata_metrics_end(
        end_metrics,
        metrics_fetch_diagnostic=getattr(orch.adapter, "last_metrics_fetch_diagnostic", None),
    )
    assert orch.phase_manager.plan is not None
    json_path, md_path, report_obj, md_text = orch.usage_ledger.generate_final_reports(
        plan=orch.phase_manager.plan,
        locked_files=orch.lock_manager.list_locks_dicts(),
        live_requests=orch.live_request_manager.list_all_dicts(),
    )
    unverified_visual = list(getattr(orch, "_unverified_visual_tasks", []))
    vis_cap = getattr(orch.adapter, "vision_capability", "unknown")
    vis_src = getattr(orch.adapter, "vision_source", None)
    if isinstance(report_obj, dict):
        caps_obj = getattr(orch.adapter, "capabilities", None)
        caps_payload = caps_obj.to_dict() if hasattr(caps_obj, "to_dict") else {}
        caps_payload["vision"] = vis_cap
        caps_payload["vision_source"] = vis_src
        report_obj["runtime_capabilities"] = caps_payload
        report_obj["unverified_visual_tasks"] = unverified_visual
        laya_sup = getattr(orch, "laya_supervisor", None)
        if laya_sup is not None and laya_sup.is_enabled():
            report_obj["laya_supervision"] = laya_sup.summary_dict()
    if unverified_visual:
        vis_lines = [
            "",
            "## Unverified Visual Checks (NOT Verified — Action Required)",
            f"- **Runtime Vision Capability:** `{vis_cap}` (`{vis_src or 'unknown'}`)",
        ]
        for item in unverified_visual:
            vis_lines.append(
                f"- Phase {item.get('phase_id', '?')} (`{item.get('source', 'workspace')}:{item.get('path', '')}`): "
                f"**{item.get('status', 'unverified')}** — reason=`{item.get('reason', 'unknown')}`"
                + (f" | question: {item['question']}" if item.get("question") else "")
            )
        md_text = md_text.rstrip() + "\n" + "\n".join(vis_lines) + "\n"
    try:
        atomic_write_json(json_path, report_obj)
        atomic_write_text(md_path, md_text)
    except Exception:
        pass
    unload_result: Optional[Dict[str, Any]] = None
    if orch._project_finished and orch.final_review_callback is not None:
        approved, should_unload = orch.final_review_callback(report_obj, md_text)
        if approved and should_unload:
            ok, msg = orch.adapter.unload_model()
            unload_result = {"confirmed": ok, "message": msg}
            orch.events.emit(EventType.LOG, f"[UNLOAD] {msg}", level="success" if ok else "warning")
    outcome = {
        "finished": orch._project_finished,
        "stopped": orch._stop_event.is_set(),
        "report_json_path": str(json_path),
        "report_md_path": str(md_path),
        "report": report_obj,
        "report_markdown": md_text,
        "unload_result": unload_result,
    }
    orch.events.emit(
        EventType.SESSION_COMPLETED,
        "All phases completed! Final report generated."
        if orch._project_finished
        else "Session paused/stopped. State saved for resume.",
        data=outcome,
        level="success" if orch._project_finished else "warning",
    )
    return outcome
