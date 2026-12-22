"""
Authoritative Phase Completion Gate for LAPO.
Enforces live user request resolution, repair-queue verification, automated/manual phase
verification, atomic SHA-256 file locking, phase advancement, and atomic Milestone Snapshots.
"""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any, Dict, List, Optional

from lapo.events import EventType
from lapo.models import PhaseStatus, utc_now_iso


def execute_phase_completion_gate(orch: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluates and commits a `complete_phase` request on behalf of `ProjectOrchestrator`."""
    active = orch.phase_manager.get_active_phase()
    summary = str(args.get("summary") or "").strip()
    files_to_lock = [str(f).strip() for f in (args.get("files_to_lock") or []) if str(f).strip()]
    raw_deps = args.get("file_dependencies") or {}
    resolved_ids = [str(rid).strip() for rid in (args.get("resolved_request_ids") or []) if str(rid).strip()]

    orch.events.emit(
        EventType.PHASE_COMPLETION_PROPOSED,
        f"Completion proposed for Phase {active.id} ({active.name})",
        data={
            "phase_id": active.id,
            "phase_name": active.name,
            "summary": summary[:300],
            "files_to_lock_count": len(files_to_lock),
            "resolved_request_ids": resolved_ids,
        },
        level="info",
    )

    # 0. Block closure if an audit/verify phase had unauthorized terminal workspace mutations
    violations = list(getattr(orch, "_audit_violations", []) or [])
    if violations:
        orch.events.emit(
            EventType.PHASE_BLOCKED,
            f"Phase {active.id} blocked: AUDIT_MODE_VIOLATION ({len(violations)} violation(s))",
            data={"phase_id": active.id, "reason": "AUDIT_MODE_VIOLATION", "violation_count": len(violations)},
            level="error",
        )
        orch.events.emit(
            EventType.LOG,
            f"[GATE REJECTED Phase {active.id}] Unauthorized workspace mutation(s) detected in {active.phase_mode} mode.",
            level="error",
        )
        return {
            "accepted": False,
            "reason": "AUDIT_MODE_VIOLATION",
            "message": (
                f"Phase cannot close because {len(violations)} unauthorized workspace mutation(s) occurred "
                f"via terminal in phase_mode='{active.phase_mode}'. Revert unauthorized changes or review before closing."
            ),
            "violations": violations,
        }

    # 1. Apply the optional Phase 6 Review Gate before the existing Live Request gate.
    # Required modes fail closed; off/advisory preserve the legacy completion path.
    review_gate = getattr(orch, "review_gate", None)
    if review_gate is not None:
        try:
            gate_result = review_gate.evaluate(active.id, reason="phase_completion")
        except Exception as gate_exc:
            gate_result = {
                "accepted": False,
                "mode": "error",
                "reason": "REVIEW_GATE_INTERNAL_ERROR",
                "message": f"Review Gate failed safely: {str(gate_exc)[:180]}",
            }
        if not gate_result.get("accepted", False):
            orch.events.emit(
                EventType.PHASE_BLOCKED,
                f"Phase {active.id} blocked: {gate_result.get('reason') or 'REVIEW_GATE_REJECTED'}",
                data={"phase_id": active.id, "reason": gate_result.get("reason"), "review_gate": gate_result},
                level="warning",
            )
            return {
                "accepted": False,
                "reason": gate_result.get("reason") or "REVIEW_GATE_REJECTED",
                "message": gate_result.get("message") or "Phase Review Gate requirements are not satisfied.",
                "review_gate": gate_result,
            }

    # 2. Check live user requests (and arbiter-approved observer requests) targeting this phase BEFORE allowing closure
    review_bridge = getattr(orch, "review_bridge", None)
    if review_bridge is not None:
        try:
            journal_obj = getattr(orch, "activity_journal", None)
            review_bridge.evaluate_and_enqueue(
                phase_id=active.id,
                run_id=getattr(journal_obj, "run_id", None) if journal_obj is not None else None,
            )
            # Deliver any `before_phase_completion` observer requests so they surface cleanly if unresolved
            orch.live_request_manager.pop_undelivered_for_phase(
                active.id, boundary="before_phase_completion"
            )
        except Exception:
            pass
    accepted_ids, remaining_reqs = orch.live_request_manager.acknowledge_requests(active.id, resolved_ids)
    if accepted_ids:
        if review_bridge is not None:
            try:
                review_bridge.on_requests_resolved(accepted_ids)
            except Exception:
                pass
        if review_gate is not None and hasattr(review_gate, "reset_timeout_escalation"):
            try:
                review_gate.reset_timeout_escalation(active.id)
            except Exception:
                pass
        for rid in accepted_ids:
            orch.events.emit(
                EventType.LIVE_REQUEST_RESOLVED,
                f"Live request '{rid}' resolved in Phase {active.id}",
                data={"phase_id": active.id, "request_id": rid},
                level="info",
            )
    if remaining_reqs:
        unaddressed = [{"request_id": r.request_id, "prompt": r.prompt} for r in remaining_reqs]
        orch.events.emit(
            EventType.PHASE_BLOCKED,
            f"Phase {active.id} blocked: UNRESOLVED_LIVE_USER_REQUESTS ({len(remaining_reqs)} remaining)",
            data={
                "phase_id": active.id,
                "reason": "UNRESOLVED_LIVE_USER_REQUESTS",
                "unresolved_request_ids": [r.request_id for r in remaining_reqs],
            },
            level="warning",
        )
        orch.events.emit(
            EventType.LOG,
            f"[GATE REJECTED Phase {active.id}] {len(remaining_reqs)} unresolved live user request(s): "
            f"{[r.request_id for r in remaining_reqs]}",
            level="warning",
        )
        return {
            "accepted": False,
            "reason": "UNRESOLVED_LIVE_USER_REQUESTS",
            "message": (
                "Phase cannot close while live user requests for this phase remain unresolved. "
                "Address each request below, verify your changes, and call `complete_phase` again "
                "with their exact `request_id`s in `resolved_request_ids`."
            ),
            "unresolved_requests": unaddressed,
            "acknowledged_ids": accepted_ids,
        }

    # 2. Check previous-phase repair obligations
    repair_obligations = orch.lock_manager.list_repair_queue()
    for obligation in repair_obligations:
        owner_phase = orch.phase_manager.get_phase_by_id(obligation.owner_phase_id)
        owner_cmds = list(owner_phase.verification_commands) if owner_phase else []

        orch.events.emit(
            EventType.LOG,
            f"[REPAIR GATE] Verifying repaired file '{obligation.path}' against Phase {obligation.owner_phase_id}...",
        )
        repair_suite = orch.verification_manager.run_phase_checks(
            obligation.owner_phase_id,
            owner_cmds,
            modified_files=[obligation.path],
        )
        orch.phase_manager.record_verification(obligation.owner_phase_id, repair_suite.to_dict())

        if repair_suite.status == "failed":
            orch.events.emit(
                EventType.LOG,
                f"[GATE REJECTED Phase {active.id}] Repair verification failed for '{obligation.path}'.",
                level="error",
            )
            return {
                "accepted": False,
                "reason": "REPAIR_VERIFICATION_FAILED",
                "message": (
                    f"Repaired file '{obligation.path}' failed owning Phase {obligation.owner_phase_id} "
                    "verification checks. Fix the issue and try again."
                ),
                "verification": repair_suite.to_dict(),
            }

        if repair_suite.status == "manual_required" and orch.approval_callback and owner_phase:
            approved, note = orch.approval_callback(owner_phase, repair_suite)
            if not approved:
                return {
                    "accepted": False,
                    "reason": "REPAIR_MANUAL_APPROVAL_REJECTED",
                    "message": f"User rejected repair of '{obligation.path}': {note}",
                }
            orch.lock_manager.relock_repaired_file(obligation.path, verification_status="manual_approved")
        else:
            orch.lock_manager.relock_repaired_file(obligation.path, verification_status="passed")

    # 3. Run active phase verification suite (custom commands OR unattended smart auto-verifier)
    plan_obj = getattr(orch.phase_manager, "plan", None)
    remaining_after = (
        [p.id for p in plan_obj.phases if p.id not in plan_obj.completed_phase_ids and p.id != active.id]
        if plan_obj is not None
        else []
    )
    is_final_phase = len(remaining_after) == 0
    orch.events.emit(
        EventType.VERIFICATION_STARTED,
        f"Starting verification suite for Phase {active.id} ({active.name})",
        data={
            "phase_id": active.id,
            "phase_name": active.name,
            "command_count": len(active.verification_commands or []),
            "is_final_phase": is_final_phase,
        },
        level="info",
    )
    suite = orch.verification_manager.run_phase_checks(
        active.id,
        active.verification_commands,
        modified_files=active.created_or_modified_files,
        is_final_phase=is_final_phase,
    )
    if suite.status == "failed":
        orch.phase_manager.record_verification(active.id, suite.to_dict())
        failed_details = [
            f"{r.command} (exit {r.exit_code}): {(r.stderr or r.stdout).strip()[:160]}"
            for r in suite.command_results
            if not r.passed
        ]
        orch.events.emit(
            EventType.PHASE_BLOCKED,
            f"Phase {active.id} blocked: VERIFICATION_FAILED",
            data={"phase_id": active.id, "reason": "VERIFICATION_FAILED", "failed_count": len(failed_details)},
            level="error",
        )
        orch.events.emit(
            EventType.LOG,
            f"[GATE REJECTED Phase {active.id}] Verification failed: {'; '.join(failed_details)}",
            level="error",
        )
        return {
            "accepted": False,
            "reason": "VERIFICATION_FAILED",
            "message": "Phase verification failed. Fix the reported errors before calling `complete_phase` again.",
            "verification": suite.to_dict(),
        }

    verification_label = "passed" if active.verification_commands else "auto_verified"
    if suite.status == "manual_required":
        orch.phase_manager.set_phase_status(active.id, PhaseStatus.AWAITING_APPROVAL)
        if orch.approval_callback is not None:
            orch.events.emit(
                EventType.STATUS,
                f"Phase {active.id} awaiting manual user approval...",
                level="warning",
            )
            approved, note = orch.approval_callback(active, suite)
            if not approved:
                orch.phase_manager.set_phase_status(active.id, PhaseStatus.ACTIVE)
                return {
                    "accepted": False,
                    "reason": "MANUAL_APPROVAL_REJECTED",
                    "message": f"User did not approve Phase {active.id} yet. Feedback: {note or 'Revise outputs.'}",
                }
            suite.manual_approved = True
            suite.status = "manual_approved"
            verification_label = "manual_approved"
        else:
            orch.usage_ledger.record_unverified_item(
                f"Phase {active.id} ({active.name}) had no automated verification commands and no interactive approver."
            )
            verification_label = "unverified_no_commands"

    orch.phase_manager.record_verification(active.id, suite.to_dict())

    # 3a. Post-Verification Lead Reviewer Approval Gate (`pass_plus_lead_reviewer`):
    # Only runs AFTER phase checks pass. Keeps local LLM warm via lightweight keep-alive pings
    # while Lead Reviewer & Reviewers inspect phase files (with anti-loop cycle cap & open-request guard).
    if review_gate is not None:
        try:
            gate_cfg = review_gate.settings()
        except Exception:
            gate_cfg = {}
        if str(gate_cfg.get("mode") or "").strip().lower() == "pass_plus_lead_reviewer":
            orch.phase_manager.set_phase_status(active.id, PhaseStatus.AWAITING_APPROVAL)
            orch.events.emit(
                EventType.STATUS,
                f"Phase {active.id} checks passed — awaiting Lead Reviewer inspection & approval...",
                level="warning",
            )

            def _has_open_reqs() -> bool:
                return bool(orch.live_request_manager.get_unresolved_for_phase(active.id))

            def _keep_local_model_warm() -> None:
                adapter = getattr(orch, "adapter", None)
                if adapter is not None and hasattr(adapter, "discover_models"):
                    try:
                        adapter.discover_models()
                    except Exception:
                        pass

            wait_res = review_gate.wait_for_lead_reviewer_approval(
                active.id,
                summary=summary or f"Phase {active.id} ({active.name}) passed verification",
                touched_files=list(set(files_to_lock) | set(active.created_or_modified_files)),
                has_open_live_requests=_has_open_reqs,
                keep_alive_fn=_keep_local_model_warm,
                stop_event=getattr(orch, "_stop_event", None),
            )
            if not wait_res.get("accepted", False):
                orch.phase_manager.set_phase_status(active.id, PhaseStatus.ACTIVE)
                reason_code = wait_res.get("reason") or "LEAD_REVIEWER_APPROVAL_REQUIRED"
                orch.events.emit(
                    EventType.PHASE_BLOCKED,
                    f"Phase {active.id} blocked: {reason_code}",
                    data={"phase_id": active.id, "reason": reason_code, "review_gate": wait_res},
                    level="warning",
                )
                # Prevent local Executor from burning tokens in a tight complete_phase retry loop
                # after escalation, timeout, or fail-fast observer/runner failure — pause cleanly
                # until Owner approves, fixes providers, or Observer Runner recovers.
                if reason_code in (
                    "REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER",
                    "REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER",
                    "OBSERVER_RUNNER_NOT_READY",
                    "OBSERVER_REVIEW_NOT_SCHEDULED",
                    "LEAD_REVIEWER_PROVIDER_FAILED",
                    "OBSERVER_REVIEW_FAILED",
                    "OBSERVER_REVIEW_INCOMPLETE",
                    "OBSERVER_REVIEW_SKIPPED_BY_LAYA_TIER",
                    "OBSERVER_REVIEW_NO_EVIDENCE",
                    "OBSERVER_REVIEW_RUNNER_UNAVAILABLE",
                    "LEAD_REVIEWER_NOT_REQUIRED",
                    "LEAD_REVIEWER_NOT_IN_REVIEW_COHORT",
                ):
                    orch.events.emit(
                        EventType.LOG,
                        f"[PHASE GATE] Phase {active.id} escalated to Owner ({reason_code}). "
                        "Auto-pausing Executor to avoid token waste. Click 'Approve Phase Gate' (or 'Resume') when ready.",
                        level="warning",
                    )
                    pause_fn = getattr(orch, "pause", None)
                    if callable(pause_fn):
                        try:
                            pause_fn(
                                f"Auto-paused: Phase {active.id} escalated to Owner ({reason_code}).",
                                reason_code=reason_code,
                                phase_id=active.id,
                            )
                        except TypeError:
                            try:
                                pause_fn(
                                    f"Auto-paused: Phase {active.id} escalated to Owner ({reason_code})."
                                )
                            except TypeError:
                                try:
                                    pause_fn()
                                except Exception:
                                    pass
                        except Exception:
                            pass
                return {
                    "accepted": False,
                    "reason": reason_code,
                    "message": wait_res.get("message") or "Lead Reviewer approval is required before closing this phase.",
                    "review_gate": wait_res,
                }
            orch.phase_manager.set_phase_status(active.id, PhaseStatus.ACTIVE)

    # 3b. Atomic pre-commit check against concurrent live/observer requests (DEF-01).
    # Lock ordering: executor_lifecycle_lock -> live_request_manager._lock.
    lifecycle_lock_getter = getattr(orch, "_get_executor_lifecycle_lock", None)
    lifecycle_lock = (
        lifecycle_lock_getter()
        if callable(lifecycle_lock_getter)
        else getattr(orch, "_executor_lifecycle_lock", None)
    )
    lock_ctx = lifecycle_lock if lifecycle_lock is not None else nullcontext()
    closed_observer_gate = False
    with lock_ctx:
        late_unresolved = orch.live_request_manager.get_unresolved_for_phase(active.id)
        if late_unresolved:
            unaddressed = [{"request_id": r.request_id, "prompt": r.prompt} for r in late_unresolved]
            orch.events.emit(
                EventType.PHASE_BLOCKED,
                f"Phase {active.id} blocked: UNRESOLVED_LIVE_USER_REQUESTS ({len(late_unresolved)} arrived during verification)",
                data={
                    "phase_id": active.id,
                    "reason": "UNRESOLVED_LIVE_USER_REQUESTS",
                    "unresolved_request_ids": [r.request_id for r in late_unresolved],
                },
                level="warning",
            )
            orch.events.emit(
                EventType.LOG,
                f"[GATE REJECTED Phase {active.id}] {len(late_unresolved)} unresolved live request(s) arrived before closure: "
                f"{[r.request_id for r in late_unresolved]}",
                level="warning",
            )
            return {
                "accepted": False,
                "reason": "UNRESOLVED_LIVE_USER_REQUESTS",
                "message": (
                    "Phase cannot close because new live or observer requests arrived during verification. "
                    "Address each request below, verify your changes, and call `complete_phase` again "
                    "with their exact `request_id`s in `resolved_request_ids`."
                ),
                "unresolved_requests": unaddressed,
                "acknowledged_ids": accepted_ids,
            }
        if is_final_phase:
            orch._accepting_observer_requests = False
            closed_observer_gate = True

    try:
        # 4. Commit file locks atomically
        explicit_lock_list = list(set(files_to_lock) | set(active.created_or_modified_files))
        dep_map: Dict[str, List[str]] = {}
        if isinstance(raw_deps, dict):
            for k, v in raw_deps.items():
                if isinstance(v, list):
                    dep_map[str(k)] = [str(x) for x in v]

        newly_locked = orch.lock_manager.commit_phase_locks(
            phase_id=active.id,
            explicit_files=explicit_lock_list,
            file_dependencies=dep_map,
            verification_status=verification_label,
        )

        # 5. Advance phase manifest
        finished, next_phase = orch.phase_manager.advance_phase(
            summary=summary or f"Completed Phase {active.id}",
            locked_files=newly_locked,
            declared_dependencies=dep_map,
        )
        orch.lock_manager.reset_session_reads()
        term_runner = getattr(orch.verification_manager, "terminal_runner", None)
        if term_runner is not None and hasattr(term_runner, "clear_low_risk_auto_approve"):
            term_runner.clear_low_risk_auto_approve(active.id)
        with lock_ctx:
            orch._phase_transitioned_this_turn = True
            orch._project_finished = finished
            if not finished and closed_observer_gate:
                orch._accepting_observer_requests = True
    except Exception:
        if closed_observer_gate:
            with lock_ctx:
                if not getattr(orch, "_project_finished", False):
                    orch._accepting_observer_requests = True
        raise

    # 6. Persist consistent post-lock state & capture atomic Phase Milestone Snapshot
    plan = orch.phase_manager.plan
    if plan is not None:
        orch.recovery_manager.save_state(
            {
                "timestamp": utc_now_iso(),
                "plan_id": plan.plan_id,
                "active_phase_id": next_phase.id if next_phase else active.id,
                "active_phase_name": next_phase.name if next_phase else active.name,
                "completed_phase_ids": list(plan.completed_phase_ids),
                "last_completed_phase_id": active.id,
                "verification_status": verification_label,
            }
        )

    # Persist a clean next-phase starting journal BEFORE taking the milestone snapshot
    # so restoring an intermediate milestone resumes cleanly at step 0 of the next phase.
    if not finished and hasattr(orch, "_build_fresh_phase_messages"):
        try:
            if not getattr(orch, "_system_prompt", ""):
                orch._system_prompt = orch.phase_manager.build_system_prompt(orch.config.tool_protocol)
            fresh_msgs = orch._build_fresh_phase_messages()
            orch.recovery_manager.save_journal(fresh_msgs)
        except Exception:
            pass
    milestone_snapshot_id: Optional[str] = None
    if orch.config.backup.enabled and orch.config.backup.milestone_on_phase_end:
        try:
            if finished:
                milestone_note = (
                    f"Phase {active.id} ({active.name}) completed ({verification_label}) [Project Finished]"
                )
            else:
                assert next_phase is not None
                milestone_note = (
                    f"Phase {active.id} ({active.name}) completed ({verification_label}) "
                    f"-> Ready for Phase {next_phase.id}"
                )
            rec = orch.backup_manager.create_snapshot(
                phase_id=active.id,
                kind="milestone",
                skip_if_unchanged=False,
                note=milestone_note,
            )
            if rec is not None:
                milestone_snapshot_id = rec.snapshot_id
        except Exception as err:
            orch.events.emit(
                EventType.BACKUP_WARNING,
                f"[BACKUP WARNING] Failed to create Phase {active.id} milestone snapshot: {err}",
                level="warning",
            )

    orch.events.emit(
        EventType.PHASE_COMPLETED,
        f"Phase {active.id} ({active.name}) completed ({verification_label})",
        data={
            "phase_id": active.id,
            "phase_name": active.name,
            "verification_status": verification_label,
            "locked_files_count": len(newly_locked),
            "milestone_snapshot_id": milestone_snapshot_id,
            "project_finished": finished,
        },
        level="success",
    )

    if finished:
        orch.events.emit(
            EventType.PHASE_CHANGED,
            f"Phase {active.id} accepted ({verification_label}). All phases completed!",
            data={
                "completed_phase_id": active.id,
                "finished": True,
                "milestone_snapshot_id": milestone_snapshot_id,
            },
            level="success",
        )
        res_done: Dict[str, Any] = {
            "accepted": True,
            "project_finished": True,
            "locked_files": newly_locked,
            "verification_status": verification_label,
            "message": "All phases completed and accepted by Orchestrator.",
        }
        if milestone_snapshot_id:
            res_done["milestone_snapshot_id"] = milestone_snapshot_id
        return res_done

    assert next_phase is not None
    orch.events.emit(
        EventType.PHASE_CHANGED,
        f"Phase {active.id} accepted ({verification_label}) -> Transitioned to Phase {next_phase.id}: {next_phase.name}",
        data={
            "completed_phase_id": active.id,
            "active_phase_id": next_phase.id,
            "active_phase_name": next_phase.name,
            "finished": False,
            "milestone_snapshot_id": milestone_snapshot_id,
        },
        level="success",
    )
    res_next: Dict[str, Any] = {
        "accepted": True,
        "project_finished": False,
        "locked_files": newly_locked,
        "verification_status": verification_label,
        "next_phase_id": next_phase.id,
        "next_phase_name": next_phase.name,
        "message": f"Phase {active.id} completed. Orchestrator is now handing off Phase {next_phase.id}.",
    }
    if milestone_snapshot_id:
        res_next["milestone_snapshot_id"] = milestone_snapshot_id
    return res_next