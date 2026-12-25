"""Structured Executor Request queue for locked-file edit requests with Laya triage & approval."""

from __future__ import annotations

import threading
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import RuntimeConfig
from lapo.events import EventBus, EventType
from lapo.models import atomic_write_json, read_json_safe, utc_now_iso


SUPPORTED_REQUEST_SEVERITIES = ("blocking", "critical", "bug", "minor", "cosmetic")
SUPPORTED_REQUEST_STATUSES = ("pending", "approved", "rejected")


@dataclass
class ExecutorRequest:
    """One structured request from the Executor asking to unlock a finalized file for repair."""

    request_id: str
    path: str
    owner_phase_id: Optional[int]
    requested_phase_id: int
    reason: str
    severity: str = "bug"
    proposed_change: str = ""
    status: str = "pending"  # "pending" | "approved" | "rejected"
    laya_triage: Dict[str, Any] = field(default_factory=dict)
    created_utc: str = field(default_factory=utc_now_iso)
    updated_utc: str = field(default_factory=utc_now_iso)
    decided_utc: Optional[str] = None
    decided_by: Optional[str] = None
    decision_note: str = ""
    live_request_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ExecutorRequest":
        return cls(
            request_id=str(data.get("request_id") or f"exreq_{uuid.uuid4().hex[:10]}"),
            path=str(data.get("path") or "").strip().replace("\\", "/").lstrip("./"),
            owner_phase_id=(int(data["owner_phase_id"]) if data.get("owner_phase_id") is not None else None),
            requested_phase_id=int(data.get("requested_phase_id") or 1),
            reason=str(data.get("reason") or ""),
            severity=str(data.get("severity") or "bug"),
            proposed_change=str(data.get("proposed_change") or ""),
            status=str(data.get("status") or "pending"),
            laya_triage=dict(data.get("laya_triage") or {}) if isinstance(data.get("laya_triage"), dict) else {},
            created_utc=str(data.get("created_utc") or utc_now_iso()),
            updated_utc=str(data.get("updated_utc") or utc_now_iso()),
            decided_utc=data.get("decided_utc"),
            decided_by=data.get("decided_by"),
            decision_note=str(data.get("decision_note") or ""),
            live_request_id=data.get("live_request_id"),
        )


def _heuristic_triage_fallback(reason: str, severity: str, proposed_change: str) -> Dict[str, Any]:
    """Deterministic fallback triage when LayaSupervisor is not attached."""
    sev = str(severity or "bug").strip().lower()
    text = f"{reason or ''}\n{proposed_change or ''}".lower()
    blocking_markers = (
        "crash", "exception", "error", "traceback", "fail", "broken", "bug",
        "overlap", "unclickable", "blocked", "security", "mismatch", "null",
        "nan", "reset", "stale", "missing", "wrong", "regression",
    )
    ignorable_markers = (
        "deprecation warning", "console warning", "cosmetic", "comment",
        "formatting", "whitespace", "minor polish", "optional cleanup", "nitpick",
    )
    has_blocking = any(m in text for m in blocking_markers) or sev in ("blocking", "critical")
    has_ignorable = any(m in text for m in ignorable_markers) or sev in ("cosmetic", "minor")
    if has_blocking and not has_ignorable:
        return {
            "verdict": "actionable",
            "recommended_action": "approve_unlock",
            "source": "heuristic",
            "laya_complexity": None,
            "laya_route": None,
            "rationale": "Functional/blocking defect indicators detected; controlled unlock recommended.",
        }
    if has_ignorable and not has_blocking:
        return {
            "verdict": "ignorable",
            "recommended_action": "reject",
            "source": "heuristic",
            "laya_complexity": None,
            "laya_route": None,
            "rationale": "Cosmetic or non-blocking polish request; keeping the locked file intact is safer.",
        }
    return {
        "verdict": "review",
        "recommended_action": "review",
        "source": "heuristic",
        "laya_complexity": None,
        "laya_route": None,
        "rationale": "Requires operator review before unlocking the finalized file.",
    }


class ExecutorRequestManager:
    """
    Persists and manages structured Executor requests to edit locked files.
    Shared cleanly across Orchestrator, Desktop GUI (`ExecutorRequestsPanel`), and MCP Admin tools.
    """

    def __init__(self, config: RuntimeConfig, event_bus: Optional[EventBus] = None) -> None:
        self.config = config
        self.events = event_bus or EventBus()
        self._lock = threading.RLock()
        self._requests: Dict[str, ExecutorRequest] = {}
        self.load()

    @property
    def storage_path(self) -> Path:
        return self.config.executor_requests_file

    def load(self) -> None:
        with self._lock:
            raw = read_json_safe(self.storage_path, default={})
            self._requests = {}
            if isinstance(raw, dict):
                items = raw.get("requests") if isinstance(raw.get("requests"), list) else list(raw.values())
                for entry in items:
                    if isinstance(entry, dict) and entry.get("path"):
                        req = ExecutorRequest.from_dict(entry)
                        self._requests[req.request_id] = req

    def save(self) -> None:
        with self._lock:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            ordered = sorted(
                self._requests.values(),
                key=lambda r: (r.created_utc, r.request_id),
                reverse=True,
            )
            atomic_write_json(
                self.storage_path,
                {
                    "schema_version": 1,
                    "updated_utc": utc_now_iso(),
                    "requests": [r.to_dict() for r in ordered],
                },
            )

    def list_requests(self, status: Optional[str] = None) -> List[ExecutorRequest]:
        with self._lock:
            self.load()
            want = str(status or "").strip().lower()
            items = list(self._requests.values())
            if want:
                items = [r for r in items if r.status == want]
            return sorted(items, key=lambda r: (r.created_utc, r.request_id), reverse=True)

    def list_requests_dicts(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self.list_requests(status=status)]

    def pending_count(self) -> int:
        return len(self.list_requests(status="pending"))

    def get_request(self, request_id: str) -> Optional[ExecutorRequest]:
        with self._lock:
            self.load()
            return self._requests.get(str(request_id or "").strip())

    def submit_request(
        self,
        rel_path: str,
        *,
        reason: str,
        severity: str = "bug",
        proposed_change: str = "",
        phase_id: int = 1,
        owner_phase_id: Optional[int] = None,
        laya_supervisor: Optional[Any] = None,
        policy: Optional[str] = None,
    ) -> Tuple[ExecutorRequest, bool]:
        """
        Register (or update an existing pending) locked-file edit request.
        Returns `(request, auto_rejected)`.
        """
        norm_path = str(rel_path or "").strip().replace("\\", "/").lstrip("./")
        if not norm_path:
            raise ValueError("path cannot be empty.")
        clean_reason = str(reason or "").strip()
        if not clean_reason:
            raise ValueError("reason cannot be empty.")
        sev = str(severity or "bug").strip().lower()
        if sev not in SUPPORTED_REQUEST_SEVERITIES:
            sev = "bug"
        clean_change = str(proposed_change or "").strip()[:4000]

        if laya_supervisor is not None and hasattr(laya_supervisor, "triage_executor_request"):
            triage = laya_supervisor.triage_executor_request(
                path=norm_path,
                reason=clean_reason,
                severity=sev,
                proposed_change=clean_change,
                phase_id=int(phase_id),
            )
        else:
            triage = _heuristic_triage_fallback(clean_reason, sev, clean_change)

        eff_policy = str(policy or getattr(self.config, "executor_request_policy", "manual_approval")).strip().lower()
        auto_rejected = eff_policy == "auto_reject_ignorable" and triage.get("verdict") == "ignorable"

        with self._lock:
            self.load()
            existing_pending = next(
                (r for r in self._requests.values() if r.path == norm_path and r.status == "pending"),
                None,
            )
            now = utc_now_iso()
            if existing_pending is not None:
                req = existing_pending
                req.reason = clean_reason[:2000]
                req.severity = sev
                req.proposed_change = clean_change
                req.requested_phase_id = int(phase_id)
                if owner_phase_id is not None:
                    req.owner_phase_id = int(owner_phase_id)
                req.laya_triage = dict(triage)
                req.updated_utc = now
            else:
                req = ExecutorRequest(
                    request_id=f"exreq_{uuid.uuid4().hex[:10]}",
                    path=norm_path,
                    owner_phase_id=(int(owner_phase_id) if owner_phase_id is not None else None),
                    requested_phase_id=int(phase_id),
                    reason=clean_reason[:2000],
                    severity=sev,
                    proposed_change=clean_change,
                    status="pending",
                    laya_triage=dict(triage),
                    created_utc=now,
                    updated_utc=now,
                )
                self._requests[req.request_id] = req

            if auto_rejected:
                req.status = "rejected"
                req.decided_utc = now
                req.decided_by = "laya:auto_policy"
                req.decision_note = (
                    f"Auto-rejected under policy 'auto_reject_ignorable': {triage.get('rationale', 'ignorable')}"
                )
            self.save()

        lvl = "info" if auto_rejected else "warning"
        verdict = triage.get("verdict", "review")
        self.events.emit(
            EventType.EXECUTOR_REQUEST_UPDATED,
            f"[EXECUTOR REQUEST] {req.request_id} for locked '{req.path}' "
            f"(severity={req.severity}, laya={verdict}, status={req.status})",
            data={"request": req.to_dict(), "pending_count": self.pending_count()},
            level=lvl,
        )
        return req, auto_rejected

    def approve_request(
        self,
        request_id: str,
        *,
        decided_by: str = "user",
        note: str = "",
        lock_manager: Optional[Any] = None,
        live_request_manager: Optional[Any] = None,
    ) -> ExecutorRequest:
        """Approve an Executor request: unlock the target file for controlled repair and notify the Executor."""
        with self._lock:
            self.load()
            req = self._requests.get(str(request_id or "").strip())
            if req is None:
                raise KeyError(f"Executor request not found: '{request_id}'.")
            if req.status != "pending":
                raise ValueError(f"Executor request '{req.request_id}' is already '{req.status}'.")

            if lock_manager is not None:
                if hasattr(lock_manager, "load"):
                    lock_manager.load()
                if lock_manager.is_locked(req.path):
                    unlock_reason = note.strip() or f"Approved {req.request_id}: {req.reason[:160]}"
                    lock_manager.unlock_for_repair(req.path, reason=unlock_reason)

            live_req_id: Optional[str] = None
            if live_request_manager is not None:
                prompt_text = (
                    f"Approved Executor Request {req.request_id}: '{req.path}' has been unlocked for controlled repair. "
                    f"Call read_file('{req.path}') first, apply your targeted fix via patch_file/multi_patch_file, "
                    "and re-verify before completing the phase."
                )
                if note.strip():
                    prompt_text += f" Operator note: {note.strip()}"
                try:
                    if hasattr(live_request_manager, "enqueue_request"):
                        lr = live_request_manager.enqueue_request(
                            prompt_text,
                            phase="active",
                            origin_type="executor_request_approval",
                            origin_actor_id=decided_by,
                        )
                        live_req_id = getattr(lr, "request_id", None)
                    elif hasattr(live_request_manager, "write_user_request"):
                        live_request_manager.write_user_request(prompt_text, phase="active")
                except Exception:
                    pass

            now = utc_now_iso()
            req.status = "approved"
            req.decided_utc = now
            req.updated_utc = now
            req.decided_by = str(decided_by or "user")
            req.decision_note = str(note or "Approved & unlocked for controlled repair").strip()
            req.live_request_id = live_req_id
            self.save()

        self.events.emit(
            EventType.EXECUTOR_REQUEST_UPDATED,
            f"[EXECUTOR REQUEST APPROVED] {req.request_id} -> unlocked '{req.path}' by {req.decided_by}.",
            data={"request": req.to_dict(), "pending_count": self.pending_count()},
            level="success",
        )
        return req

    def reject_request(
        self,
        request_id: str,
        *,
        decided_by: str = "user",
        note: str = "",
        live_request_manager: Optional[Any] = None,
    ) -> ExecutorRequest:
        """Reject an Executor request while keeping the target file locked."""
        with self._lock:
            self.load()
            req = self._requests.get(str(request_id or "").strip())
            if req is None:
                raise KeyError(f"Executor request not found: '{request_id}'.")
            if req.status != "pending":
                raise ValueError(f"Executor request '{req.request_id}' is already '{req.status}'.")

            live_req_id: Optional[str] = None
            if live_request_manager is not None:
                reason_txt = note.strip() or "File must remain locked; skip this change."
                prompt_text = (
                    f"Rejected Executor Request {req.request_id} for locked file '{req.path}': {reason_txt} "
                    "Do NOT attempt to modify this locked file; continue without editing it."
                )
                try:
                    if hasattr(live_request_manager, "enqueue_request"):
                        lr = live_request_manager.enqueue_request(
                            prompt_text,
                            phase="active",
                            origin_type="executor_request_rejection",
                            origin_actor_id=decided_by,
                        )
                        live_req_id = getattr(lr, "request_id", None)
                    elif hasattr(live_request_manager, "write_user_request"):
                        live_request_manager.write_user_request(prompt_text, phase="active")
                except Exception:
                    pass

            now = utc_now_iso()
            req.status = "rejected"
            req.decided_utc = now
            req.updated_utc = now
            req.decided_by = str(decided_by or "user")
            req.decision_note = str(note or "Rejected by operator").strip()
            req.live_request_id = live_req_id
            self.save()

        self.events.emit(
            EventType.EXECUTOR_REQUEST_UPDATED,
            f"[EXECUTOR REQUEST REJECTED] {req.request_id} for '{req.path}' by {req.decided_by}.",
            data={"request": req.to_dict(), "pending_count": self.pending_count()},
            level="info",
        )
        return req
