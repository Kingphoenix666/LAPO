"""
Review-to-Live-Request Bridge for LAPO's Multi-Agent Supervision Upgrade (Phase 4).

Connects `ReviewRoom` artifacts, `ActivityJournal`, `FindingArbiter`, and
`LiveRequestManager` through a single controlled internal channel.
Observers never write `user_request.json` or inject raw text into the Executor.
"""

from __future__ import annotations

import json
import threading
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from lapo.core.live_request_manager import LiveRequestManager
from lapo.review.arbiter import ArbiterPolicy, FindingArbiter, save_live_request_policy
from lapo.review.journal import ActivityJournal
from lapo.review.room import resolve_review_room_dir


class ReviewLiveRequestBridge:
    """Single-writer bridge from Review Room findings to LAPO's LiveRequestManager."""

    def __init__(
        self,
        *,
        review_room_dir: str | Path,
        arbiter: FindingArbiter,
        live_request_manager: LiveRequestManager,
        journal: ActivityJournal,
        policy_path: Optional[str | Path] = None,
        executor_lifecycle_lock: Optional[threading.RLock] = None,
        accepting_requests_check: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.review_room_dir = Path(review_room_dir)
        self.arbiter = arbiter
        self.live_request_manager = live_request_manager
        self.journal = journal
        self.policy_path: Optional[Path] = Path(policy_path) if policy_path else None
        self._lock = threading.RLock()
        self._executor_lifecycle_lock: Optional[threading.RLock] = executor_lifecycle_lock
        self._accepting_requests_check: Optional[Callable[[], bool]] = accepting_requests_check

    def attach_executor_lifecycle_gate(
        self,
        lock: Optional[threading.RLock],
        accepting_check: Optional[Callable[[], bool]],
    ) -> None:
        """Bind this bridge to an Orchestrator lifecycle lock & fail-closed gate."""
        self._executor_lifecycle_lock = lock
        self._accepting_requests_check = accepting_check

    def _lifecycle_context(self) -> Any:
        return self._executor_lifecycle_lock if self._executor_lifecycle_lock is not None else nullcontext()

    def _is_executor_accepting_requests(self) -> bool:
        check = self._accepting_requests_check
        if check is None:
            return True
        try:
            return bool(check())
        except Exception:
            return False

    @classmethod
    def from_orchestrator_dir(
        cls,
        orchestrator_dir: str | Path,
        *,
        live_request_manager: LiveRequestManager,
        journal: ActivityJournal,
        policy: Optional[ArbiterPolicy] = None,
        policy_path: Optional[str | Path] = None,
        executor_lifecycle_lock: Optional[threading.RLock] = None,
        accepting_requests_check: Optional[Callable[[], bool]] = None,
    ) -> "ReviewLiveRequestBridge":
        orch_dir = Path(orchestrator_dir)
        candidate = Path(policy_path) if policy_path else (orch_dir / "review_policy.json")
        resolved_policy = policy
        if resolved_policy is None:
            if candidate.is_file():
                try:
                    resolved_policy = ArbiterPolicy.load(candidate)
                except Exception:
                    resolved_policy = ArbiterPolicy()
            else:
                resolved_policy = ArbiterPolicy()
        arbiter = FindingArbiter(
            orch_dir / "review_arbiter",
            journal=journal,
            policy=resolved_policy,
        )
        return cls(
            review_room_dir=resolve_review_room_dir(orch_dir),
            arbiter=arbiter,
            live_request_manager=live_request_manager,
            journal=journal,
            policy_path=candidate,
            executor_lifecycle_lock=executor_lifecycle_lock,
            accepting_requests_check=accepting_requests_check,
        )

    # ------------------------------------------------------------------
    # Review Room Artifact Loading
    # ------------------------------------------------------------------
    @staticmethod
    def _read_jsonl_filtered(
        path: Path,
        *,
        phase_id: int,
        run_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if not path.is_file():
            return []
        rows: List[Dict[str, Any]] = []
        clean_run = str(run_id or "").strip()
        filter_run = bool(clean_run and clean_run != "uninitialized")
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(obj, dict):
                        continue
                    rec_phase = obj.get("phase_id")
                    if rec_phase is not None:
                        try:
                            if int(rec_phase) != int(phase_id):
                                continue
                        except (TypeError, ValueError):
                            continue
                    if filter_run:
                        rec_run = str(obj.get("run_id") or "").strip()
                        if rec_run and rec_run != "uninitialized" and rec_run != clean_run:
                            continue
                    rows.append(obj)
        except OSError:
            return []
        return rows

    def _resolve_active_cycle_digest(
        self,
        phase_id: int,
        run_id: Optional[str] = None,
    ) -> Optional[str]:
        cycles_path = self.review_room_dir / "active_cycles.json"
        if not cycles_path.is_file():
            return None
        try:
            raw = json.loads(cycles_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError, TypeError):
            return None
        if not isinstance(raw, dict):
            return None
        target_run = str(run_id or getattr(self.journal, "run_id", "") or "").strip()
        target_proj = str(getattr(self.journal, "project_id", "") or "").strip()
        best_digest: Optional[str] = None
        best_ts = ""
        for entry in raw.values():
            if not isinstance(entry, dict):
                continue
            try:
                if int(entry.get("phase_id") if entry.get("phase_id") is not None else -1) != int(phase_id):
                    continue
            except (TypeError, ValueError):
                continue
            if target_run and target_run != "uninitialized":
                entry_run = str(entry.get("run_id") or "").strip()
                if entry_run and entry_run != "uninitialized" and entry_run != target_run:
                    continue
            if target_proj:
                entry_proj = str(entry.get("project_id") or "").strip()
                if entry_proj and entry_proj != target_proj:
                    continue
            dig = str(entry.get("evidence_digest") or "").strip()
            ts = str(entry.get("updated_utc") or "")
            if dig and (best_digest is None or ts >= best_ts):
                best_digest = dig
                best_ts = ts
        return best_digest

    def load_phase_review_records(
        self,
        phase_id: int,
        *,
        run_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        effective_run = str(run_id or getattr(self.journal, "run_id", "") or "").strip() or None
        findings = self._read_jsonl_filtered(
            self.review_room_dir / "findings.jsonl", phase_id=phase_id, run_id=effective_run
        )
        messages = self._read_jsonl_filtered(
            self.review_room_dir / "messages.jsonl", phase_id=phase_id, run_id=effective_run
        )
        suggestions = self._read_jsonl_filtered(
            self.review_room_dir / "suggestions.jsonl", phase_id=phase_id, run_id=effective_run
        )
        active_digest = self._resolve_active_cycle_digest(phase_id, run_id=effective_run)
        if active_digest:
            findings = [
                r for r in findings
                if not str(r.get("evidence_digest") or "").strip()
                or str(r.get("evidence_digest") or "").strip() == active_digest
            ]
            messages = [
                r for r in messages
                if not str(r.get("evidence_digest") or "").strip()
                or str(r.get("evidence_digest") or "").strip() == active_digest
            ]
            suggestions = [
                r for r in suggestions
                if not str(r.get("evidence_digest") or "").strip()
                or str(r.get("evidence_digest") or "").strip() == active_digest
            ]
        return findings, messages, suggestions

    # ------------------------------------------------------------------
    # Pre-Delivery Stale Evidence Revalidation
    # ------------------------------------------------------------------
    def revalidate_in_flight_requests(
        self,
        active_phase_id: Optional[int] = None,
        *,
        include_delivered: bool = False,
    ) -> List[str]:
        """
        Revalidate queued observer-originated Live Requests against latest file revisions.
        Any queued request whose evidence is now stale is superseded before delivery.
        User-originated requests are never touched.
        """
        superseded: List[str] = []
        with self._lock:
            in_flight = self.live_request_manager.get_in_flight_observer_requests(
                active_phase_id=active_phase_id
            )
            for req in in_flight:
                if req.delivered_to_model and not include_delivered:
                    continue
                if not req.evidence_revision_ids:
                    continue
                is_cur, reason = self.arbiter.are_revision_ids_current(req.evidence_revision_ids)
                if not is_cur:
                    if self.live_request_manager.supersede_observer_request(req.request_id, reason=reason):
                        superseded.append(req.request_id)
        return superseded

    # ------------------------------------------------------------------
    # Durable ActivityJournal Outbox Recovery (DEF-02)
    # ------------------------------------------------------------------
    def flush_pending_journal_events(self) -> Dict[str, Any]:
        """Replay pending outbox events into ActivityJournal idempotently (exactly-once)."""
        replayed: List[str] = []
        failed: List[Dict[str, str]] = []
        with self._lock:
            pending = self.arbiter.list_pending_journal_events()
            for item in pending:
                idem_key = str(item.get("idempotency_key") or "").strip()
                if not idem_key:
                    continue
                try:
                    self.journal.append_event(
                        str(item.get("event_type") or "arbiter.proposal.rejected"),
                        str(item.get("summary") or ""),
                        phase_id=item.get("phase_id"),
                        actor_id=str(item.get("actor_id") or "user"),
                        actor_role=str(item.get("actor_role") or "user"),
                        visibility_class=str(item.get("visibility_class") or "observer_safe"),
                        metadata=dict(item.get("metadata") or {}),
                        idempotency_key=idem_key,
                    )
                    self.arbiter.ack_pending_journal_event(idem_key)
                    replayed.append(idem_key)
                except Exception as err:
                    failed.append({"idempotency_key": idem_key, "error": str(err)[:200]})
            remaining = len(self.arbiter.list_pending_journal_events())
        return {
            "ok": len(failed) == 0,
            "replayed": replayed,
            "failed": failed,
            "remaining": remaining,
        }

    # ------------------------------------------------------------------
    # Main Arbitration & Controlled Enqueue
    # ------------------------------------------------------------------
    def evaluate_and_enqueue(
        self,
        *,
        phase_id: int,
        run_id: Optional[str] = None,
        primary_available: bool = True,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate Review Room findings for `phase_id`, enforce authority & anti-flood
        controls via `FindingArbiter`, and enqueue at most ONE approved Live Request.
        """
        try:
            self.flush_pending_journal_events()
        except Exception:
            pass
        # Lock ordering: executor_lifecycle_lock -> bridge._lock -> arbiter._lock -> lrm._lock
        with self._lifecycle_context():
            with self._lock:
                superseded_ids = self.revalidate_in_flight_requests(active_phase_id=phase_id)
                findings, messages, suggestions = self.load_phase_review_records(phase_id, run_id=run_id)
                in_flight_count = len(self.live_request_manager.get_in_flight_observer_requests())

                arb = self.arbiter.arbitrate(
                    phase_id=phase_id,
                    findings=findings,
                    messages=messages,
                    suggestions=suggestions,
                    in_flight_observer_count=in_flight_count,
                    primary_available=primary_available,
                    now_utc=now_utc,
                )

                enqueued_dict: Optional[Dict[str, Any]] = None
                enqueue_status = "none"
                selected = arb.get("selected")
                if isinstance(selected, dict):
                    if not self._is_executor_accepting_requests():
                        enqueue_status = "executor_not_accepting_requests"
                    else:
                        req, enqueue_status = self.live_request_manager.enqueue_arbiter_request(
                            prompt=str(selected.get("prompt") or ""),
                            phase=str(phase_id),
                            origin_type="multi_agent_review",
                            origin_actor_id=str(selected.get("owner_actor_id") or "arbiter"),
                            finding_ids=list(selected.get("finding_ids") or []),
                            authority_policy_id=str(selected.get("authority_policy_id") or ""),
                            evidence_revision_ids=list(selected.get("evidence_revision_ids") or []),
                            priority=str(selected.get("priority") or "medium"),
                            dedupe_key=str(selected.get("dedupe_key") or ""),
                            delivery_policy=str(selected.get("delivery_policy") or "safe_tool_boundary"),
                        )
                        if req is not None and enqueue_status == "queued":
                            self.arbiter.record_enqueued(selected, request_id=req.request_id, now_utc=now_utc)
                            selected["request_id"] = req.request_id
                            enqueued_dict = req.to_dict()

                return {
                    "ok": True,
                    "phase_id": phase_id,
                    "superseded_request_ids": superseded_ids,
                    "enqueue_status": enqueue_status,
                    "enqueued_request": enqueued_dict,
                    "arbitration": arb,
                }

    # ------------------------------------------------------------------
    # Manual Proposal Approval / Rejection & Resolution Sync
    # ------------------------------------------------------------------
    def approve_proposal_and_enqueue(
        self,
        proposal_id: str,
        *,
        approver_id: str = "user",
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        try:
            self.flush_pending_journal_events()
        except Exception:
            pass
        # Lock ordering: executor_lifecycle_lock -> bridge._lock -> arbiter._lock -> lrm._lock
        with self._lifecycle_context():
            with self._lock:
                if not self._is_executor_accepting_requests():
                    # Fail-closed: preserve the proposal in pending state when Executor is closing/stopped.
                    return {
                        "ok": False,
                        "status": "executor_not_accepting_requests",
                        "enqueued_request": None,
                    }
                self.revalidate_in_flight_requests()
                approved, status = self.arbiter.approve_proposal(proposal_id, approver_id=approver_id)
                if approved is None:
                    return {"ok": False, "status": status, "enqueued_request": None}

                req, enq_status = self.live_request_manager.enqueue_arbiter_request(
                    prompt=str(approved.get("prompt") or ""),
                    phase=str(approved.get("phase_id", "active")),
                    origin_type="multi_agent_review",
                    origin_actor_id=str(approver_id or "user"),
                    finding_ids=list(approved.get("finding_ids") or []),
                    authority_policy_id=str(approved.get("authority_policy_id") or ""),
                    evidence_revision_ids=list(approved.get("evidence_revision_ids") or []),
                    priority=str(approved.get("priority") or "medium"),
                    dedupe_key=str(approved.get("dedupe_key") or ""),
                    delivery_policy=str(approved.get("delivery_policy") or "safe_tool_boundary"),
                )
                if req is None or enq_status != "queued":
                    return {
                        "ok": False,
                        "status": enq_status,
                        "enqueued_request": req.to_dict() if req is not None else None,
                    }
                self.arbiter.record_enqueued(approved, request_id=req.request_id, now_utc=now_utc)
                return {
                    "ok": True,
                    "status": "queued",
                    "enqueued_request": req.to_dict(),
                }

    def _room_id_for_proposal(self, finding_ids: Sequence[str], phase_id: Optional[int]) -> Optional[str]:
        """Resolve the room identifier from finding provenance without reading private messages."""
        wanted = {str(fid) for fid in finding_ids if str(fid)}
        path = self.review_room_dir / "findings.jsonl"
        if not wanted or not path.is_file():
            return None
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in reversed(handle.readlines()):
                    try:
                        record = json.loads(line)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(record, dict) or record.get("kind") != "finding":
                        continue
                    if str(record.get("finding_id") or "") not in wanted:
                        continue
                    if phase_id is not None and record.get("phase_id") != phase_id:
                        continue
                    room_id = str(record.get("room_id") or "").strip()
                    if room_id:
                        return room_id[:64]
        except OSError:
            return None
        return None

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        approver_id: str = "user",
        reason: str = "rejected_by_user",
    ) -> bool:
        with self._lock:
            proposal = self.arbiter.get_proposal(proposal_id)
            if proposal is None:
                return False

            canonical_pid = str(proposal.get("decision_id") or proposal_id)
            finding_ids = [
                str(fid) for fid in (proposal.get("finding_ids") or []) if str(fid)
            ]
            phase_id = proposal.get("phase_id")
            try:
                phase_value = int(phase_id) if phase_id is not None else None
            except (TypeError, ValueError):
                phase_value = None
            room_id = self._room_id_for_proposal(finding_ids, phase_value)
            idem_key = f"arbiter.proposal.rejected:{canonical_pid}"
            metadata: Dict[str, Any] = {
                "proposal_id": canonical_pid,
                "finding_ids": finding_ids,
                "room_id": room_id,
                "phase": phase_value,
                "authority_policy_id": str(proposal.get("authority_policy_id") or self.arbiter.policy.policy_id),
                "reason": str(reason or "rejected_by_user")[:160],
                "idempotency_key": idem_key,
            }
            if len(finding_ids) == 1:
                metadata["finding_id"] = finding_ids[0]
            pending_event: Dict[str, Any] = {
                "idempotency_key": idem_key,
                "event_type": "arbiter.proposal.rejected",
                "summary": f"User rejected Arbiter proposal {canonical_pid}.",
                "phase_id": phase_value,
                "actor_id": str(approver_id or "user"),
                "actor_role": "user",
                "visibility_class": "observer_safe",
                "metadata": metadata,
            }
            if not self.arbiter.reject_proposal(
                proposal_id,
                approver_id=approver_id,
                reason=reason,
                pending_journal_event=pending_event,
            ):
                return False

            try:
                self.journal.append_event(
                    "arbiter.proposal.rejected",
                    pending_event["summary"],
                    phase_id=phase_value,
                    actor_id=str(approver_id or "user"),
                    actor_role="user",
                    visibility_class="observer_safe",
                    metadata=metadata,
                    idempotency_key=idem_key,
                )
            except Exception as err:
                # Arbiter state and durable outbox record are already persisted atomically.
                # Surface the split clearly while retaining the outbox entry for replay.
                raise RuntimeError(
                    "The proposal was rejected and persisted by the Arbiter, but the "
                    "ActivityJournal event could not be written. The event has been queued "
                    "in the durable outbox for idempotent replay once journal storage recovers."
                ) from err
            self.arbiter.ack_pending_journal_event(idem_key)
            return True

    def on_requests_resolved(self, resolved_ids: Sequence[str]) -> List[str]:
        return self.arbiter.mark_requests_resolved(resolved_ids)

    def pause(self, *, actor_id: str = "user") -> bool:
        return self.arbiter.set_paused(True, actor_id=actor_id)

    def resume(self, *, actor_id: str = "user") -> bool:
        return self.arbiter.set_paused(False, actor_id=actor_id)

    def update_policy(
        self,
        new_policy: ArbiterPolicy,
        *,
        persist: bool = True,
        policy_path: Optional[str | Path] = None,
        actor_id: str = "user",
    ) -> ArbiterPolicy:
        with self._lock:
            updated = self.arbiter.update_policy(new_policy, actor_id=actor_id)
            target = Path(policy_path) if policy_path else self.policy_path
            if persist and target is not None:
                save_live_request_policy(target, updated)
            return updated

    def get_status_board(self) -> Dict[str, Any]:
        board = self.arbiter.get_status_board()
        in_flight = [r.to_dict() for r in self.live_request_manager.get_in_flight_observer_requests()]
        board["in_flight_observer_requests"] = in_flight
        board["pending_journal_events_count"] = len(self.arbiter.list_pending_journal_events())
        return board
