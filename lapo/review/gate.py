"""Phase 6 review gate integrated with LAPO phase completion.

Modes are deliberately opt-in. The default is off; advisory can never block.
Required modes fail closed when their prerequisites or evidence are unavailable.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

from lapo.config import atomic_write_json, read_json_safe
from lapo.mcp.identities import make_builtin_principal
from lapo.models import utc_now_iso
from lapo.review.journal import ActivityJournal, scrub_text_for_journal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom, resolve_review_room_dir

SUPPORTED_REVIEW_GATE_MODES = (
    "off",
    "advisory",
    "required_findings_resolved",
    "required_owner_review",
    "manual",
    "pass_plus_lead_reviewer",
)


class PhaseReviewGate:
    def __init__(
        self,
        orchestrator_dir: str | Path,
        *,
        journal: ActivityJournal,
        review_bridge: Any,
        observer_runner: Any = None,
    ) -> None:
        self.orchestrator_dir = Path(orchestrator_dir).expanduser().resolve()
        self.policy_path = self.orchestrator_dir / "review_policy.json"
        self.decisions_path = self.orchestrator_dir / "review_gate_decisions.json"
        self.approval_requests_path = self.orchestrator_dir / "phase_approval_requests.json"
        self.journal = journal
        self.review_bridge = review_bridge
        self.observer_runner = observer_runner

    def settings(self) -> Dict[str, Any]:
        if self.policy_path.is_file():
            try:
                raw = json.loads(self.policy_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {"mode": "invalid", "invalid_mode": "malformed_review_policy"}
        else:
            raw = {}
        if not isinstance(raw, dict):
            return {"mode": "invalid", "invalid_mode": "invalid_review_policy_root"}
        mar = raw.get("multi_agent_review", {})
        gate = mar.get("review_gate", {}) if isinstance(mar, dict) else {}
        if not isinstance(gate, dict):
            return {"mode": "off"}
        mode = str(gate.get("mode") or "off").strip().lower()
        if mode not in SUPPORTED_REVIEW_GATE_MODES:
            # Unknown policy values fail closed if the operator tried to enable the gate.
            return {"mode": "invalid", "invalid_mode": mode}
        return dict(gate, mode=mode)

    def fingerprint(self, phase_id: int) -> str:
        # Identify paths touched by this phase, then fingerprint their newest committed
        # revisions globally. A later-phase or external MCP edit must invalidate an old approval.
        records = self.journal.list_file_revisions(limit=500)
        if len(records) >= 500:
            raise RuntimeError(
                "Manual Review Gate fingerprint exceeds the bounded 500-revision scan; "
                "refusing to approve a potentially incomplete revision set."
            )
        phase_paths = {
            str(record.get("path") or "")
            for record in records
            if isinstance(record, dict) and int(record.get("phase_id") or -1) == int(phase_id)
        }
        latest: Dict[str, Dict[str, Any]] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            path = str(record.get("path") or "")
            if not path or path not in phase_paths or path in latest:
                continue
            latest[path] = record
        basis = "\n".join(
            f"{path}:{item.get('file_revision_id')}:{item.get('content_hash')}"
            for path, item in sorted(latest.items())
        )
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()

    def _room_board(self, phase_id: int) -> Dict[str, Any]:
        policy = ReviewPolicy.load(self.policy_path)
        room = ReviewRoom(
            resolve_review_room_dir(self.orchestrator_dir),
            journal=self.journal,
            policy=policy,
            project_id=self.journal.project_id,
            run_id=self.journal.run_id,
            phase_id=int(phase_id),
        )
        principal = make_builtin_principal("admin")
        policy.authorize(principal, "board")
        return room.get_board(principal)

    def _arbiter_state(self) -> Dict[str, Any]:
        raw = read_json_safe(self.orchestrator_dir / "review_arbiter" / "arbiter_state.json", default={})
        return raw if isinstance(raw, dict) else {}

    def approve_manual(self, phase_id: int, *, actor_id: str = "user", note: str = "") -> Dict[str, Any]:
        target = int(phase_id)
        fingerprint = self.fingerprint(target)
        current = read_json_safe(self.decisions_path, default={})
        decisions = current if isinstance(current, dict) else {}
        decisions[str(target)] = {
            "phase_id": target,
            "fingerprint": fingerprint,
            "run_id": self.journal.run_id,
            "decision": "approved",
            "actor_id": str(actor_id or "user"),
            "note": str(note or "")[:1000],
            "decided_utc": utc_now_iso(),
        }
        atomic_write_json(self.decisions_path, decisions)
        self._resolve_approval_request(target, status="approved", actor_id=actor_id, note=note)
        return {"ok": True, "phase_id": target, "decision": "approved", "fingerprint": fingerprint}

    def reject_manual(self, phase_id: int, *, actor_id: str = "user", reason: str = "") -> Dict[str, Any]:
        target = int(phase_id)
        current = read_json_safe(self.decisions_path, default={})
        decisions = current if isinstance(current, dict) else {}
        decisions[str(target)] = {
            "phase_id": target,
            "fingerprint": self.fingerprint(target),
            "run_id": self.journal.run_id,
            "decision": "rejected",
            "actor_id": str(actor_id or "user"),
            "note": str(reason or "rejected_by_user")[:1000],
            "decided_utc": utc_now_iso(),
        }
        atomic_write_json(self.decisions_path, decisions)
        self._resolve_approval_request(target, status="rejected", actor_id=actor_id, note=reason)
        return {"ok": True, "phase_id": target, "decision": "rejected"}

    def _load_approval_requests(self) -> Dict[str, Dict[str, Any]]:
        raw = read_json_safe(self.approval_requests_path, default={})
        return raw if isinstance(raw, dict) else {}

    def list_approval_requests(self) -> List[Dict[str, Any]]:
        reqs = self._load_approval_requests()
        return [dict(v) for _, v in sorted(reqs.items(), key=lambda kv: str(kv[0])) if isinstance(v, dict)]

    def reset_escalated_request(self, phase_id: int) -> bool:
        """
        Clear a leftover `escalated_to_owner` approval record when the operator resumes
        a stopped session (e.g. after fixing observer settings) so observers & Lead Reviewer
        get a fresh inspection cycle instead of immediately blocking before running.
        """
        reqs = self._load_approval_requests()
        key = str(int(phase_id))
        item = reqs.get(key)
        if isinstance(item, dict) and str(item.get("status") or "") == "escalated_to_owner":
            reqs.pop(key, None)
            atomic_write_json(self.approval_requests_path, reqs)
            return True
        return False

    def reset_timeout_escalation(self, phase_id: int) -> bool:
        """
        Clear an `escalated_to_owner` record caused by an approval wait timeout (or before
        reaching `max_review_cycles`), or a transient provider-failure record, once the
        Executor resolves a Live Request or the Observer Runner recovers cleanly.
        """
        reqs = self._load_approval_requests()
        key = str(int(phase_id))
        item = reqs.get(key)
        if not isinstance(item, dict):
            return False
        status = str(item.get("status") or "")
        failure_reason = str(item.get("observer_failure_reason") or "").strip()
        if status == "pending_review" and failure_reason in (
            "LEAD_REVIEWER_PROVIDER_FAILED",
            "OBSERVER_REVIEW_FAILED",
            "OBSERVER_REVIEW_INCOMPLETE",
        ):
            reqs.pop(key, None)
            atomic_write_json(self.approval_requests_path, reqs)
            return True
        if status != "escalated_to_owner":
            return False
        reason = str(item.get("escalation_reason") or "").strip().lower()
        cycle = int(item.get("cycle") or 0)
        max_cycles = max(1, int(item.get("max_review_cycles") or 2))
        if reason == "timeout" or cycle < max_cycles:
            reqs.pop(key, None)
            atomic_write_json(self.approval_requests_path, reqs)
            return True
        return False

    def _resolve_approval_request(self, phase_id: int, *, status: str, actor_id: str, note: str = "") -> None:
        reqs = self._load_approval_requests()
        key = str(int(phase_id))
        item = reqs.get(key)
        if isinstance(item, dict):
            item["status"] = status
            item["resolved_by"] = str(actor_id or "user")
            item["resolved_utc"] = utc_now_iso()
            if note:
                item["note"] = str(note)[:500]
            reqs[key] = item
            atomic_write_json(self.approval_requests_path, reqs)
            try:
                self.journal.append_event(
                    "phase.approval.resolved",
                    f"Phase {phase_id} approval {status} by {actor_id}",
                    phase_id=int(phase_id),
                    actor_id=str(actor_id or "user"),
                    actor_role="admin",
                    visibility_class="observer_safe",
                    metadata={"phase_id": int(phase_id), "status": status, "note": str(note)[:240]},
                )
            except Exception:
                pass

    def register_lead_reviewer_approval_request(
        self,
        phase_id: int,
        *,
        summary: str = "",
        touched_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Create or advance a durable `phase_approval_request` for the Lead Reviewer inbox.
        Enforces anti-loop cycle tracking (`cycle`, `delta_only`, `max_review_cycles`).
        """
        target = int(phase_id)
        cfg = self.settings()
        max_cycles = max(1, min(int(cfg.get("max_review_cycles_per_phase") or 2), 10))
        lead_actor = str(cfg.get("lead_reviewer_actor_id") or cfg.get("owner_actor_id") or "admin").strip()
        fp = self.fingerprint(target)
        reqs = self._load_approval_requests()
        prev = reqs.get(str(target)) if isinstance(reqs.get(str(target)), dict) else None
        prev_cycle = int(prev.get("cycle") or 0) if prev else 0
        prev_fp = str(prev.get("fingerprint") or "") if prev else ""
        prev_run = str(prev.get("run_id") or "") if prev else ""
        prev_lead = str(prev.get("lead_reviewer") or "").strip() if prev else ""
        same_run = (not prev_run) or (prev_run == str(self.journal.run_id))
        same_lead = (not prev_lead) or (prev_lead == lead_actor)
        if prev and prev_fp == fp and same_run and same_lead and prev.get("status") in ("pending_review", "escalated_to_owner"):
            return dict(prev)
        if prev and (not same_run or not same_lead):
            prev_cycle = 0

        cycle = prev_cycle + 1
        delta_only = cycle > 1
        # Allow `max_cycles` rounds of change requests PLUS one final verification pass
        # (`cycle == max_cycles + 1`) so fixes for the last cycle can auto-approve if clean,
        # and escalate to Owner only if blocking issues still remain (or cycle > max_cycles + 1).
        final_verification_only = cycle == (max_cycles + 1)
        escalated = cycle > (max_cycles + 1)
        record: Dict[str, Any] = {
            "phase_id": target,
            "fingerprint": fp,
            "run_id": self.journal.run_id,
            "cycle": cycle,
            "max_review_cycles": max_cycles,
            "delta_only": delta_only,
            "final_verification_only": final_verification_only,
            "lead_reviewer": lead_actor,
            "summary": str(summary or "")[:600],
            "touched_files": list(touched_files or [])[:40],
            "status": "escalated_to_owner" if escalated else "pending_review",
            "requested_utc": utc_now_iso(),
        }
        if escalated:
            record["escalation_reason"] = "cycle_limit"
        reqs[str(target)] = record
        atomic_write_json(self.approval_requests_path, reqs)
        try:
            cycle_tag = (
                f"final verify after {max_cycles}/{max_cycles}, delta-only"
                if final_verification_only
                else f"cycle {cycle}/{max_cycles}{', delta-only' if delta_only else ''}"
            )
            self.journal.append_event(
                "phase.approval.requested",
                (
                    f"Phase {target} passed checks and awaits Lead Reviewer ({lead_actor}) inspection "
                    f"[{cycle_tag}]"
                ),
                phase_id=target,
                actor_id="executor:local",
                actor_role="executor",
                visibility_class="observer_safe",
                metadata={
                    "phase_id": target,
                    "fingerprint": fp,
                    "cycle": cycle,
                    "max_review_cycles": max_cycles,
                    "delta_only": delta_only,
                    "final_verification_only": final_verification_only,
                    "lead_reviewer": lead_actor,
                    "status": record["status"],
                },
            )
        except Exception:
            pass
        return record

    def wait_for_lead_reviewer_approval(
        self,
        phase_id: int,
        *,
        summary: str = "",
        touched_files: Optional[List[str]] = None,
        has_open_live_requests: Optional[Callable[[], bool]] = None,
        keep_alive_fn: Optional[Callable[[], None]] = None,
        stop_event: Optional[threading.Event] = None,
        poll_interval_s: float = 1.0,
    ) -> Dict[str, Any]:
        """
        Execute `pass_plus_lead_reviewer` post-verification approval flow with:
        1. Strict guard refusing approval if any open/unread Live Requests exist.
        2. Mandatory Lead Reviewer + Reviewers inspection (no blind auto-approve).
        3. Anti-loop cycle cap (`max_review_cycles_per_phase`) escalating to Owner.
        4. Periodic local-model keep-alive pings so VRAM weights do NOT unload during multi-minute pending wait.
        """
        target = int(phase_id)
        cfg = self.settings()
        keep_alive_s = max(10.0, min(float(cfg.get("keep_alive_interval_s") or 45.0), 300.0))
        timeout_s = max(0.0, min(float(cfg.get("approval_timeout_s") or 300.0), 3600.0))

        # Rule 1: If open/unread Live Requests exist for this phase, Lead Reviewer MUST NOT approve
        if has_open_live_requests and has_open_live_requests():
            return {
                "accepted": False,
                "mode": "pass_plus_lead_reviewer",
                "reason": "OPEN_LIVE_REQUESTS_MUST_BE_ADDRESSED_FIRST",
                "message": "Unread or unresolved Live Requests exist for this phase. Address them before Lead Reviewer approval.",
            }

        # Check if already explicitly approved for the exact current fingerprint
        existing_dec = self._manual_decision(target)
        if existing_dec and existing_dec.get("decision") == "approved":
            return {
                "accepted": True,
                "mode": "pass_plus_lead_reviewer",
                "status": "lead_reviewer_approved",
                "decision": existing_dec,
            }

        req = self.register_lead_reviewer_approval_request(
            target, summary=summary, touched_files=touched_files
        )
        if req.get("status") == "escalated_to_owner":
            is_timeout_esc = str(req.get("escalation_reason") or "").strip().lower() == "timeout"
            return {
                "accepted": False,
                "mode": "pass_plus_lead_reviewer",
                "reason": (
                    "REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER"
                    if is_timeout_esc
                    else "REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER"
                ),
                "message": (
                    f"Phase {target} is awaiting Lead Reviewer approval (prior review wait timed out). "
                    "Approve or resume in LAPO Desktop / VS Code."
                    if is_timeout_esc
                    else (
                        f"Phase {target} reached the anti-loop review limit ({req['max_review_cycles']} cycles). "
                        "Escalated to Local Owner: approve or issue a final instruction in LAPO / VS Code."
                    )
                ),
                "approval_request": req,
            }

        # Trigger internal Observer Runner if configured & enabled so Reviewers + Lead inspect phase files.
        # Fail fast when an enabled internal runner cannot start or cannot enqueue the required review.
        # A deliberately disabled internal runner remains compatible with externally connected MCP
        # observers and the explicit owner-approval workflow.
        if self.observer_runner is not None:
            start_error: Optional[str] = None
            try:
                runner_started = bool(self.observer_runner.start())
            except Exception as exc:
                runner_started = False
                start_error = f"{type(exc).__name__}: {scrub_text_for_journal(str(exc), max_chars=200)}"

            runner_status: Dict[str, Any] = {}
            status_fn = getattr(self.observer_runner, "get_status", None)
            if callable(status_fn):
                try:
                    value = status_fn()
                    if isinstance(value, dict):
                        runner_status = value
                except Exception as exc:
                    start_error = start_error or f"status_probe_failed: {type(exc).__name__}: {scrub_text_for_journal(str(exc), max_chars=160)}"

            status_name = str(runner_status.get("status") or "").strip().lower()
            health = {
                "started": runner_started,
                "status": status_name or ("running" if runner_started else "start_failed"),
                "last_error": str(runner_status.get("last_error") or start_error or "")[:320] or None,
                "configured_observers": list(runner_status.get("configured_observers") or []),
                "missing_required_observers": list(runner_status.get("missing_required_observers") or []),
            }
            reqs = self._load_approval_requests()
            current_req = reqs.get(str(target))
            if isinstance(current_req, dict):
                current_req["observer_runner_health"] = health
                reqs[str(target)] = current_req
                atomic_write_json(self.approval_requests_path, reqs)
                req = dict(current_req)

            if not runner_started and status_name != "disabled_by_policy":
                req = self._load_approval_requests().get(str(target), req)
                if isinstance(req, dict):
                    req["observer_failure_reason"] = "OBSERVER_RUNNER_NOT_READY"
                    reqs = self._load_approval_requests()
                    reqs[str(target)] = req
                    atomic_write_json(self.approval_requests_path, reqs)
                return {
                    "accepted": False,
                    "mode": "pass_plus_lead_reviewer",
                    "reason": "OBSERVER_RUNNER_NOT_READY",
                    "message": (
                        "The internal Observer Runner could not start, so LAPO did not enter the normal "
                        "approval wait. Check Multi-Agent Review settings, required providers, and Vault credentials."
                    ),
                    "approval_request": req,
                    "observer_runner": health,
                }

            if runner_started:
                scheduler = getattr(self.observer_runner, "scheduler", None)
                if scheduler is None:
                    health["status"] = "scheduler_missing"
                    health["last_error"] = "Observer Runner started without a review scheduler."
                    reqs = self._load_approval_requests()
                    current_req = reqs.get(str(target))
                    if isinstance(current_req, dict):
                        current_req["observer_runner_health"] = health
                        current_req["observer_failure_reason"] = "OBSERVER_REVIEW_NOT_SCHEDULED"
                        reqs[str(target)] = current_req
                        atomic_write_json(self.approval_requests_path, reqs)
                        req = dict(current_req)
                    return {
                        "accepted": False,
                        "mode": "pass_plus_lead_reviewer",
                        "reason": "OBSERVER_REVIEW_NOT_SCHEDULED",
                        "message": "Observer Runner started without a review scheduler; the phase was not sent for review.",
                        "approval_request": req,
                        "observer_runner": health,
                    }
                try:
                    scheduled = scheduler.schedule(target, "phase_approval_request", immediate=True)
                except Exception as exc:
                    scheduled = False
                    health["last_error"] = f"schedule_failed: {type(exc).__name__}: {scrub_text_for_journal(str(exc), max_chars=160)}"
                if scheduled is False:
                    health["status"] = "scheduling_failed"
                    health["last_error"] = health.get("last_error") or "Observer Runner did not accept the required phase review task."
                    reqs = self._load_approval_requests()
                    current_req = reqs.get(str(target))
                    if isinstance(current_req, dict):
                        current_req["observer_runner_health"] = health
                        current_req["observer_failure_reason"] = "OBSERVER_REVIEW_NOT_SCHEDULED"
                        reqs[str(target)] = current_req
                        atomic_write_json(self.approval_requests_path, reqs)
                        req = dict(current_req)
                    return {
                        "accepted": False,
                        "mode": "pass_plus_lead_reviewer",
                        "reason": "OBSERVER_REVIEW_NOT_SCHEDULED",
                        "message": "Observer Runner did not accept the required phase review task.",
                        "approval_request": req,
                        "observer_runner": health,
                    }

        # Wait loop keeping local model warm while polling for Lead Reviewer approval or blocking Live Request
        start_m = time.monotonic()
        deadline = start_m + timeout_s
        # While ObserverRunner is actively running on this phase (e.g. mid Cross-Review),
        # allow bounded deadline extensions up to a hard safety cap so a live review is not
        # cut off right before finishing.
        active_hard_cap = start_m + (min(3600.0, max(timeout_s * 2.5, timeout_s + 600.0)) if timeout_s > 0 else 0.0)
        last_keep_alive = start_m
        sleep_step = max(0.05, min(float(poll_interval_s), 2.0))

        while True:
            if stop_event is not None and stop_event.is_set():
                return {
                    "accepted": False,
                    "mode": "pass_plus_lead_reviewer",
                    "reason": "APPROVAL_WAIT_CANCELLED",
                    "message": "Phase approval wait was stopped by operator.",
                }

            # Evaluate newly arrived blocking observer proposals via bridge if available
            if self.review_bridge is not None:
                try:
                    self.review_bridge.evaluate_and_enqueue(phase_id=target, run_id=self.journal.run_id)
                except Exception:
                    pass

            if has_open_live_requests and has_open_live_requests():
                if bool(req.get("final_verification_only")):
                    reqs_cur = self._load_approval_requests()
                    if str(target) in reqs_cur and isinstance(reqs_cur[str(target)], dict):
                        reqs_cur[str(target)]["status"] = "escalated_to_owner"
                        reqs_cur[str(target)]["escalation_reason"] = "cycle_limit"
                        atomic_write_json(self.approval_requests_path, reqs_cur)
                        req = dict(reqs_cur[str(target)])
                    return {
                        "accepted": False,
                        "mode": "pass_plus_lead_reviewer",
                        "reason": "REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER",
                        "message": (
                            f"Phase {target} still has blocking findings after the anti-loop review limit "
                            f"({req['max_review_cycles']} cycles). Escalated to Local Owner: approve or issue "
                            "a final instruction in LAPO / VS Code."
                        ),
                        "approval_request": req,
                    }
                self._resolve_approval_request(
                    target,
                    status="changes_requested",
                    actor_id=str(req.get("lead_reviewer") or "lead_reviewer"),
                    note="Blocking findings dispatched via Live Request.",
                )
                return {
                    "accepted": False,
                    "mode": "pass_plus_lead_reviewer",
                    "reason": "LEAD_REVIEWER_REQUESTED_CHANGES",
                    "message": "Lead Reviewer dispatched blocking changes via Live Request before closing this phase.",
                    "approval_request": req,
                }

            dec = self._manual_decision(target)
            if dec and dec.get("decision") == "approved":
                return {
                    "accepted": True,
                    "mode": "pass_plus_lead_reviewer",
                    "status": "lead_reviewer_approved",
                    "decision": dec,
                }
            if dec and dec.get("decision") == "rejected":
                return {
                    "accepted": False,
                    "mode": "pass_plus_lead_reviewer",
                    "reason": "LEAD_REVIEWER_REJECTED",
                    "message": f"Lead Reviewer rejected Phase {target}: {dec.get('note') or 'Revise outputs.'}",
                    "decision": dec,
                }

            # A completed Runner cycle that is still incomplete/failed must not consume the full
            # approval timeout. Fail fast only when its evidence is still current (or an explicit
            # final-phase trigger failed before evidence could be produced).
            if self.observer_runner is not None:
                last_res_for_failure = getattr(self.observer_runner, "_last_result", None)
                if (
                    isinstance(last_res_for_failure, dict)
                    and int(last_res_for_failure.get("phase_id") or -1) == target
                    and str(last_res_for_failure.get("run_id") or "") == str(self.journal.run_id)
                ):
                    failed_status = str(last_res_for_failure.get("status") or "").strip().lower()
                    trigger = str(last_res_for_failure.get("trigger") or "")
                    current_result = False
                    if failed_status in ("independent_review_pending", "cross_review_partial"):
                        digest = str(last_res_for_failure.get("evidence_digest") or "")
                        current_digest_fn = getattr(self.observer_runner, "_current_evidence_digest", None)
                        try:
                            current_digest = current_digest_fn(target) if callable(current_digest_fn) else None
                        except Exception:
                            current_digest = None
                        current_result = bool(digest and current_digest and digest == current_digest)
                    elif failed_status == "error":
                        current_result = (
                            "phase_approval_request" in trigger
                            or "phase_completion_proposed" in trigger
                        )
                    if current_result:
                        active_fn = getattr(self.observer_runner, "is_phase_review_active", None)
                        try:
                            still_active = bool(active_fn(target)) if callable(active_fn) else False
                        except Exception:
                            still_active = False
                        if not still_active:
                            lead_actor = str(req.get("lead_reviewer") or "").strip().lower()
                            lead_key = lead_actor[9:] if lead_actor.startswith("observer:") else lead_actor
                            observer_results = last_res_for_failure.get("observers") or {}
                            lead_result = observer_results.get(lead_key) if isinstance(observer_results, dict) else None
                            lead_failed = isinstance(lead_result, dict) and str(lead_result.get("status") or "").lower() == "failed"
                            reason = (
                                "LEAD_REVIEWER_PROVIDER_FAILED"
                                if lead_failed
                                else "OBSERVER_REVIEW_FAILED"
                                if failed_status == "error"
                                else "OBSERVER_REVIEW_INCOMPLETE"
                            )
                            reqs = self._load_approval_requests()
                            current_req = reqs.get(str(target))
                            if isinstance(current_req, dict):
                                current_req["observer_failure_reason"] = reason
                                reqs[str(target)] = current_req
                                atomic_write_json(self.approval_requests_path, reqs)
                                req = dict(current_req)
                            return {
                                "accepted": False,
                                "mode": "pass_plus_lead_reviewer",
                                "reason": reason,
                                "message": (
                                    "The internal Observer Runner finished this review attempt without a complete "
                                    "required review. Inspect the Runner health and Observer results, correct the "
                                    "provider/configuration problem, then retry the phase gate."
                                ),
                                "approval_request": req,
                                "runner": last_res_for_failure,
                            }

            # If the internal API ObserverRunner finished reviewing the exact phase evidence
            # with zero open live requests and zero pending/conflicting proposals, auto-approve only
            # when the actual configured Lead Reviewer completed an independent review.
            if self.observer_runner is not None:
                last_res = getattr(self.observer_runner, "_last_result", None)
                if (
                    isinstance(last_res, dict)
                    and last_res.get("ok") is True
                    and int(last_res.get("phase_id") or -1) == target
                    and str(last_res.get("run_id") or "") == str(self.journal.run_id)
                ):
                    r_status = str(last_res.get("status") or "")
                    if r_status in ("skipped_by_laya_tier", "no_evidence", "disabled", "configuration_error"):
                        # A skipped or empty review is not an approval. Only treat it as the
                        # current Gate attempt when its trigger is a final-phase review request.
                        trigger = str(last_res.get("trigger") or "")
                        is_gate_trigger = (
                            "phase_approval_request" in trigger
                            or "phase_completion_proposed" in trigger
                        )
                        active_fn = getattr(self.observer_runner, "is_phase_review_active", None)
                        try:
                            still_active = bool(active_fn(target)) if callable(active_fn) else False
                        except Exception:
                            still_active = False
                        if is_gate_trigger and not still_active:
                            reason = (
                                "OBSERVER_REVIEW_SKIPPED_BY_LAYA_TIER"
                                if r_status == "skipped_by_laya_tier"
                                else "OBSERVER_REVIEW_NO_EVIDENCE"
                                if r_status == "no_evidence"
                                else "OBSERVER_REVIEW_RUNNER_UNAVAILABLE"
                            )
                            reqs = self._load_approval_requests()
                            current_req = reqs.get(str(target))
                            if isinstance(current_req, dict):
                                current_req["observer_failure_reason"] = reason
                                reqs[str(target)] = current_req
                                atomic_write_json(self.approval_requests_path, reqs)
                                req = dict(current_req)
                            return {
                                "accepted": False,
                                "mode": "pass_plus_lead_reviewer",
                                "reason": reason,
                                "message": (
                                    "The internal Observer Runner did not complete an actual review for this phase "
                                    f"(status={r_status}). LAPO will not auto-approve this phase."
                                ),
                                "approval_request": req,
                                "runner": last_res,
                            }
                    digest_ok = False
                    if r_status == "reviewed":
                        cur_dig_fn = getattr(self.observer_runner, "_current_evidence_digest", None)
                        cur_dig = cur_dig_fn(target) if callable(cur_dig_fn) else last_res.get("evidence_digest")
                        digest_ok = bool(cur_dig) and cur_dig == last_res.get("evidence_digest")
                    if digest_ok:
                        lead_actor = str(req.get("lead_reviewer") or "").strip().lower()
                        if lead_actor.startswith("observer:"):
                            selected_raw = last_res.get("selected_observers") or []
                            required_raw = last_res.get("required_observers") or []
                            selected_actors = {
                                str(item or "").strip().lower()
                                if str(item or "").strip().lower().startswith("observer:")
                                else f"observer:{str(item or '').strip().lower()}"
                                for item in selected_raw
                                if str(item or "").strip()
                            }
                            required_actors = {
                                str(item or "").strip().lower()
                                if str(item or "").strip().lower().startswith("observer:")
                                else f"observer:{str(item or '').strip().lower()}"
                                for item in required_raw
                                if str(item or "").strip()
                            }
                            lead_selected = lead_actor in selected_actors
                            lead_required = lead_actor in required_actors
                            if not lead_selected or not lead_required:
                                failure_reason = (
                                    "LEAD_REVIEWER_NOT_REQUIRED"
                                    if lead_selected and not lead_required
                                    else "LEAD_REVIEWER_NOT_IN_REVIEW_COHORT"
                                )
                                reqs = self._load_approval_requests()
                                current_req = reqs.get(str(target))
                                if isinstance(current_req, dict):
                                    current_req["observer_failure_reason"] = failure_reason
                                    reqs[str(target)] = current_req
                                    atomic_write_json(self.approval_requests_path, reqs)
                                    req = dict(current_req)
                                return {
                                    "accepted": False,
                                    "mode": "pass_plus_lead_reviewer",
                                    "reason": failure_reason,
                                    "message": (
                                        f"Configured Lead Reviewer '{lead_actor}' must be both selected and required "
                                        "for independent review of the completed phase. LAPO will not auto-approve it."
                                    ),
                                    "approval_request": req,
                                    "runner": last_res,
                                }
                        else:
                            # A human/admin owner must approve explicitly; a clean non-lead model
                            # review is not a substitute for the configured owner.
                            digest_ok = False
                    if digest_ok:
                        has_pending_props = False
                        if self.review_bridge is not None and hasattr(self.review_bridge, "get_board"):
                            try:
                                b = self.review_bridge.get_board()
                                for item in list(b.get("pending_proposals") or []) + list(b.get("needs_user_decision") or []):
                                    if int(item.get("phase_id") or -1) == target:
                                        has_pending_props = True
                                        break
                            except Exception:
                                pass
                        open_reqs = bool(has_open_live_requests and has_open_live_requests())
                        if not open_reqs and not has_pending_props:
                            lead_actor = str(req.get("lead_reviewer") or "observer:lead_reviewer")
                            auto_note = (
                                f"Auto-approved after internal review ({r_status}, tier={last_res.get('laya_tier') or 'ALL'}) "
                                "completed with zero blocking findings."
                            )
                            auto_dec = self.approve_manual(target, actor_id=lead_actor, note=auto_note)
                            return {
                                "accepted": True,
                                "mode": "pass_plus_lead_reviewer",
                                "status": "lead_reviewer_approved",
                                "decision": auto_dec,
                                "runner": last_res,
                            }

            now_m = time.monotonic()
            if keep_alive_fn is not None and (now_m - last_keep_alive) >= keep_alive_s:
                last_keep_alive = now_m
                try:
                    keep_alive_fn()
                except Exception:
                    pass

            if timeout_s <= 0 or now_m >= deadline:
                # If the internal ObserverRunner is actively reviewing this phase right now
                # (e.g. executing Cross-Review), extend the deadline cleanly up to `active_hard_cap`
                # so a live review is never cut off mid-flight.
                runner_active = False
                if timeout_s > 0 and now_m < active_hard_cap and self.observer_runner is not None:
                    active_fn = getattr(self.observer_runner, "is_phase_review_active", None)
                    if callable(active_fn):
                        try:
                            runner_active = bool(active_fn(target))
                        except Exception:
                            runner_active = False
                if runner_active:
                    ext_step = min(120.0, max(0.25, timeout_s * 0.5))
                    deadline = min(active_hard_cap, now_m + ext_step)
                    time.sleep(min(sleep_step, max(0.01, deadline - now_m)))
                    continue
                # Escalate cleanly to owner instead of hanging forever
                reqs = self._load_approval_requests()
                if str(target) in reqs and isinstance(reqs[str(target)], dict):
                    reqs[str(target)]["status"] = "escalated_to_owner"
                    reqs[str(target)]["escalation_reason"] = "timeout"
                    atomic_write_json(self.approval_requests_path, reqs)
                return {
                    "accepted": False,
                    "mode": "pass_plus_lead_reviewer",
                    "reason": "REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER",
                    "message": (
                        f"Phase {target} is awaiting Lead Reviewer approval (timeout reached). "
                        "Approve in LAPO Desktop or VS Code Roles & Gate tab."
                    ),
                    "approval_request": req,
                }

            time.sleep(min(sleep_step, max(0.01, deadline - now_m)))

    def _manual_decision(self, phase_id: int) -> Optional[Dict[str, Any]]:
        raw = read_json_safe(self.decisions_path, default={})
        if not isinstance(raw, dict):
            return None
        item = raw.get(str(int(phase_id)))
        if not isinstance(item, dict):
            return None
        if str(item.get("fingerprint") or "") != self.fingerprint(phase_id):
            return {"decision": "stale", "note": "The reviewed files changed after the manual decision."}
        return item

    def evaluate(self, phase_id: int, *, reason: str = "phase_completion") -> Dict[str, Any]:
        phase = int(phase_id)
        config = self.settings()
        mode = str(config.get("mode") or "off")
        if mode == "off":
            return {"accepted": True, "mode": mode, "status": "disabled"}
        if mode == "invalid":
            return {"accepted": False, "mode": mode, "reason": "INVALID_REVIEW_GATE_MODE"}

        # Advisory mode can run a best-effort review but never blocks phase completion.
        if mode == "advisory":
            if self.observer_runner is not None:
                try:
                    was_started = bool(getattr(self.observer_runner, "_started", False))
                    self.observer_runner.start()
                    scheduler = getattr(self.observer_runner, "scheduler", None)
                    # In a live Orchestrator run, PHASE_COMPLETION_PROPOSED was already
                    # delivered to the subscribed scheduler. Only enqueue here when this
                    # call had to start the scheduler after that event.
                    if not was_started and scheduler is not None:
                        scheduler.schedule(phase, reason, immediate=True)
                except Exception:
                    pass
            return {"accepted": True, "mode": mode, "status": "advisory_only"}

        if mode == "pass_plus_lead_reviewer":
            # In `pass_plus_lead_reviewer`, verification checks MUST pass first;
            # post-verification approval is handled in `phase_gate.py` via `wait_for_lead_reviewer_approval`.
            return {"accepted": True, "mode": mode, "status": "deferred_until_post_verification"}

        if mode == "manual":
            decision = self._manual_decision(phase)
            if decision and decision.get("decision") == "approved":
                return {"accepted": True, "mode": mode, "status": "manually_approved", "decision": decision}
            return {
                "accepted": False,
                "mode": mode,
                "reason": "REVIEW_GATE_MANUAL_APPROVAL_REQUIRED",
                "message": "A user must approve the current review fingerprint in the Multi-Agent Review panel.",
                "decision": decision,
            }

        if self.observer_runner is None:
            return {
                "accepted": False,
                "mode": mode,
                "reason": "OBSERVER_RUNNER_UNAVAILABLE",
                "message": "Required review policy is enabled but the internal Observer Runner is unavailable.",
            }

        run_result = self.observer_runner.run_phase(phase, reason=reason, wait_lock=True)
        if run_result.get("ok") and run_result.get("status") == "skipped_by_laya_tier":
            return {
                "accepted": True,
                "mode": mode,
                "status": "skipped_by_laya_tier",
                "laya_tier": run_result.get("laya_tier"),
                "runner": run_result,
            }
        if not run_result.get("ok") or run_result.get("status") != "reviewed":
            return {
                "accepted": False,
                "mode": mode,
                "reason": "OBSERVER_REVIEW_NOT_COMPLETED",
                "message": "Both independent reviews and the cross-review stage must complete successfully before this required gate can pass.",
                "runner": run_result,
            }

        try:
            board = self._room_board(phase)
        except Exception as exc:
            return {
                "accepted": False,
                "mode": mode,
                "reason": "REVIEW_ROOM_UNAVAILABLE",
                "message": f"Could not validate required review evidence: {str(exc)[:180]}",
            }

        completed = set(board.get("completed_independent_observers") or [])
        required = set(board.get("required_independent_observers") or ())
        selected_actors = {
            f"observer:{str(k).strip().lower()}"
            for k in (run_result.get("selected_observers") or [])
            if str(k).strip()
        }
        if run_result.get("laya_tier") and selected_actors:
            required = (required & selected_actors) or selected_actors
        if required - completed:
            return {
                "accepted": False,
                "mode": mode,
                "reason": "INDEPENDENT_REVIEW_INCOMPLETE",
                "message": "Every required Observer must finish its independent review before this phase can close.",
                "missing_observers": sorted(required - completed),
            }

        if mode == "required_owner_review":
            req_list = list(board.get("required_independent_observers") or ())
            default_owner = req_list[0] if req_list else "observer:gpt"
            owner = str(config.get("owner_actor_id") or default_owner).strip().lower()
            if run_result.get("laya_tier") and selected_actors and owner not in selected_actors:
                return {
                    "accepted": True,
                    "mode": mode,
                    "status": "tier_routed_review_completed",
                    "laya_tier": run_result.get("laya_tier"),
                    "selected_observers": sorted(selected_actors),
                }
            if owner not in completed:
                return {
                    "accepted": False,
                    "mode": mode,
                    "reason": "REQUIRED_OWNER_REVIEW_MISSING",
                    "message": f"The required review owner '{owner}' has not completed an independent review.",
                }
            return {"accepted": True, "mode": mode, "status": "owner_review_completed", "owner_actor_id": owner}

        if mode == "required_findings_resolved":
            state = self._arbiter_state()
            resolved = set(str(x) for x in (state.get("resolved_finding_ids") or []))
            rejected = set(str(x) for x in (state.get("rejected_finding_ids") or []))
            stale = set(str(x) for x in (state.get("stale_finding_ids") or []))
            min_severity = str(config.get("min_severity") or "medium").lower()
            rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
            min_rank = rank.get(min_severity, 3)
            unresolved = []
            for item in board.get("findings", []):
                finding_id = str(item.get("finding_id") or "")
                severity = str(item.get("severity") or "info").lower()
                status = str(item.get("current_status") or item.get("status") or "")
                if not finding_id or rank.get(severity, 1) < min_rank:
                    continue
                if status == "stale" or finding_id in stale:
                    unresolved.append({"finding_id": finding_id, "status": "stale", "title": item.get("title")})
                elif finding_id not in resolved and finding_id not in rejected:
                    unresolved.append({"finding_id": finding_id, "status": "unresolved", "title": item.get("title")})
            if unresolved:
                return {
                    "accepted": False,
                    "mode": mode,
                    "reason": "REVIEW_FINDINGS_UNRESOLVED",
                    "message": "Required findings must be resolved or explicitly rejected through LAPO before phase completion.",
                    "unresolved_findings": unresolved[:30],
                }
            return {"accepted": True, "mode": mode, "status": "findings_resolved"}

        return {"accepted": False, "mode": mode, "reason": "UNSUPPORTED_REVIEW_GATE_MODE"}
