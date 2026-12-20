"""
Independent background watcher & persistent queue for mid-flight user instructions.
Monitors `.orchestrator/requests/user_request.json` (with fallback support for legacy
`Workspace/user_request.json`), consumes once atomically, and archives to
`.orchestrator/requests/readed_user_request_<timestamp>.json` so requests are never re-read
and the project workspace root stays clean.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import RuntimeConfig
from lapo.events import EventBus, EventType
from lapo.models import (
    LiveUserRequest,
    atomic_write_json,
    read_json_safe,
    utc_now_iso,
)


def _resolve_requests_dir(workspace_dir: Path, config: Optional[RuntimeConfig] = None) -> Path:
    if config is not None:
        return config.requests_audit_dir
    ws = Path(workspace_dir).expanduser().resolve()
    saved = RuntimeConfig.load_project_settings(ws)
    if isinstance(saved, dict):
        try:
            merged = dict(saved)
            merged["workspace_dir"] = str(ws)
            return RuntimeConfig.from_dict(merged).requests_audit_dir
        except Exception:
            pass
    return RuntimeConfig(workspace_dir=ws).requests_audit_dir


def publish_live_request_file(
    workspace_dir: Path,
    prompt: str,
    phase: str = "active",
    request_id: Optional[str] = None,
    wait_if_busy_s: float = 2.0,
    config: Optional[RuntimeConfig] = None,
) -> LiveUserRequest:
    """
    Atomically publish `<state_root>/requests/user_request.json` without overwriting an unconsumed request.
    Used by Desktop GUI, CLI (`lapo request`), and automated tests.
    """
    req_dir = _resolve_requests_dir(workspace_dir, config=config)
    req_dir.mkdir(parents=True, exist_ok=True)
    target = req_dir / "user_request.json"

    clean_prompt = (prompt or "").strip()
    if not clean_prompt:
        raise ValueError("Live request prompt cannot be empty.")

    # Wait briefly if a running watcher is about to consume an existing file
    deadline = time.time() + max(0.0, wait_if_busy_s)
    while target.exists() and time.time() < deadline:
        time.sleep(0.1)

    if target.exists():
        raise FileExistsError(
            f"An unconsumed 'user_request.json' already exists in '{req_dir}'. "
            "Refusing to overwrite it before the orchestrator consumes it."
        )

    req = LiveUserRequest(
        request_id=request_id or f"req-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}",
        phase=str(phase or "active").strip(),
        prompt=clean_prompt,
        timestamp=utc_now_iso(),
    )
    payload = {
        "request_id": req.request_id,
        "phase": req.phase,
        "prompt": req.prompt,
        "timestamp": req.timestamp,
    }
    atomic_write_json(target, payload)
    return req


class LiveRequestManager:
    """
    Runs a dedicated background watcher thread independent of model SSE streaming,
    ensuring mid-flight user instructions are detected even during long thinking streams.
    """

    def __init__(self, config: RuntimeConfig, event_bus: Optional[EventBus] = None) -> None:
        self.config = config
        self.workspace_root = config.workspace_dir.resolve()
        self.events = event_bus or EventBus()

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._requests: Dict[str, LiveUserRequest] = {}
        self._pending_file_sig: Optional[Tuple[int, int]] = None

        self.load()

    @property
    def canonical_request_file(self) -> Path:
        return self.config.requests_audit_dir / "user_request.json"

    @property
    def legacy_orchestrator_request_file(self) -> Path:
        return self.workspace_root / ".orchestrator" / "requests" / "user_request.json"

    @property
    def legacy_request_file(self) -> Path:
        return self.workspace_root / "user_request.json"

    def _find_incoming_request_file(self) -> Optional[Path]:
        if self.canonical_request_file.is_file():
            return self.canonical_request_file
        if self.legacy_orchestrator_request_file != self.canonical_request_file and self.legacy_orchestrator_request_file.is_file():
            return self.legacy_orchestrator_request_file
        if self.legacy_request_file.is_file():
            return self.legacy_request_file
        return None

    @staticmethod
    def _move_file_atomic(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(src, dst)
        except OSError:
            shutil.move(str(src), str(dst))

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _stat_pending_file(self) -> Optional[Tuple[int, int]]:
        try:
            st = self.config.pending_requests_file.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def load(self) -> None:
        with self._lock:
            sig = self._stat_pending_file()
            raw = read_json_safe(self.config.pending_requests_file, default=[])
            self._requests = {}
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("request_id"):
                        req = LiveUserRequest.from_dict(item)
                        self._requests[req.request_id] = req
            self._pending_file_sig = sig

    def _sync_from_disk_if_changed(self) -> int:
        """
        Merge any externally added/updated Live Requests (e.g., enqueued by the `lapo.mcp`
        subprocess for TeamHub remote AI helpers or VS Code) into the in-memory queue
        without clobbering local delivery/resolution state.
        """
        with self._lock:
            sig = self._stat_pending_file()
            if sig is None or sig == self._pending_file_sig:
                return 0
            raw = read_json_safe(self.config.pending_requests_file, default=[])
            added = 0
            if isinstance(raw, list):
                for item in raw:
                    if not isinstance(item, dict) or not item.get("request_id"):
                        continue
                    disk_req = LiveUserRequest.from_dict(item)
                    existing = self._requests.get(disk_req.request_id)
                    if existing is None:
                        self._requests[disk_req.request_id] = disk_req
                        added += 1
                    else:
                        # Monotonic merge: never regress resolved/delivered state backward
                        if disk_req.resolved and not existing.resolved:
                            existing.resolved = True
                            existing.resolved_at = disk_req.resolved_at or existing.resolved_at
                            existing.delivery_state = disk_req.delivery_state or existing.delivery_state
                        if disk_req.delivered_to_model and not existing.delivered_to_model:
                            existing.delivered_to_model = True
                            existing.delivered_at = disk_req.delivered_at or existing.delivered_at
            self._pending_file_sig = sig
            return added

    def save(self) -> None:
        with self._lock:
            ordered = sorted(self._requests.values(), key=lambda r: r.timestamp)
            atomic_write_json(
                self.config.pending_requests_file,
                [r.to_dict() for r in ordered],
            )
            self._pending_file_sig = self._stat_pending_file()

    # ------------------------------------------------------------------
    # Background Watcher Lifecycle
    # ------------------------------------------------------------------
    def start_watcher(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._watch_loop,
            name="LAPO-LiveRequestWatcher",
            daemon=True,
        )
        self._thread.start()

    def stop_watcher(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None

    def _watch_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as err:
                self.events.emit(
                    EventType.LOG,
                    f"[LIVE REQUEST WATCHER] Warning: {err}",
                    level="warning",
                )
            self._stop_event.wait(timeout=max(0.2, self.config.live_request_poll_s))

    # ------------------------------------------------------------------
    # Atomic One-Time Consumption & `readed_` Archive in .orchestrator/requests/
    # ------------------------------------------------------------------
    def _build_readed_filename(self) -> Path:
        self.config.requests_audit_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        candidate = self.config.requests_audit_dir / f"readed_user_request_{stamp}.json"
        counter = 1
        while candidate.exists():
            candidate = self.config.requests_audit_dir / f"readed_user_request_{stamp}_{counter}.json"
            counter += 1
        return candidate

    def poll_once(self) -> Optional[LiveUserRequest]:
        """
        Check `.orchestrator/requests/user_request.json` (and legacy `Workspace/user_request.json`) once,
        and sync any cross-process updates written to `pending_requests.json` (e.g., from `lapo.mcp`).
        Strictly ignores any file with the `readed_` prefix and archives consumed files inside
        `.orchestrator/requests/` so workspace root remains untouched.
        """
        self._sync_from_disk_if_changed()
        src = self._find_incoming_request_file()
        if src is None:
            return None

        with self._lock:
            src = self._find_incoming_request_file()
            if src is None:
                return None

            # Retry briefly in case an external editor is mid-write
            parsed: Optional[Dict[str, Any]] = None
            last_err: Optional[Exception] = None
            for _ in range(5):
                try:
                    raw_text = src.read_text(encoding="utf-8").strip()
                    if not raw_text:
                        time.sleep(0.1)
                        continue
                    obj = json.loads(raw_text)
                    if isinstance(obj, dict):
                        parsed = obj
                        break
                except Exception as err:
                    last_err = err
                    time.sleep(0.1)

            if parsed is None:
                self.events.emit(
                    EventType.LOG,
                    f"[LIVE REQUEST] Could not parse user_request.json yet: {last_err}",
                    level="warning",
                )
                return None

            prompt = str(parsed.get("prompt") or "").strip()
            if not prompt:
                # Archive empty/invalid request so it does not spin forever
                renamed = self._build_readed_filename()
                self._move_file_atomic(src, renamed)
                return None

            req_id = str(
                parsed.get("request_id")
                or f"req-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
            ).strip()
            phase_target = str(parsed.get("phase") or "active").strip()
            ts = str(parsed.get("timestamp") or utc_now_iso())

            # Move source file directly into .orchestrator/requests/readed_user_request_<timestamp>.json
            readed_path = self._build_readed_filename()
            self._move_file_atomic(src, readed_path)

            # Prevent duplicate ingestion of an already-known request_id
            if req_id in self._requests:
                return self._requests[req_id]

            req = LiveUserRequest(
                request_id=req_id,
                phase=phase_target,
                prompt=prompt,
                timestamp=ts,
                source_file="user_request.json",
                archived_file=readed_path.name,
                delivered_to_model=False,
                resolved=False,
            )
            self._requests[req.request_id] = req
            self.save()

            self.events.emit(
                EventType.LIVE_REQUEST_RECEIVED,
                f"[LIVE REQUEST] Consumed '{req.request_id}' (target phase={req.phase}) -> renamed to {readed_path.name}",
                data=req.to_dict(),
                level="warning",
            )
            return req

    # ------------------------------------------------------------------
    # Controlled Internal Arbiter Channel (Never Touches user_request.json)
    # ------------------------------------------------------------------
    @staticmethod
    def _is_observer_origin(req: LiveUserRequest) -> bool:
        return str(req.origin_type or "user").strip().lower() not in ("user", "operator_mcp")

    def enqueue_operator_request(
        self,
        *,
        prompt: str,
        phase: str | int = "active",
        request_id: Optional[str] = None,
        origin_actor_id: str = "admin",
    ) -> Tuple[Optional[LiveUserRequest], str]:
        """
        Enqueue a human/operator-authorized Live Request submitted via MCP/VS Code.
        Treated as operator/user priority (never blocks or collides with the Arbiter's
        single-in-flight observer request slot).
        """
        clean_prompt = str(prompt or "").strip()
        if not clean_prompt:
            return None, "empty_prompt"
        with self._lock:
            self._sync_from_disk_if_changed()
            req_id = str(
                request_id
                or f"opreq-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
            ).strip()
            if req_id in self._requests:
                return self._requests[req_id], "duplicate_request_id"
            req = LiveUserRequest(
                request_id=req_id,
                phase=str(phase if phase is not None else "active").strip(),
                prompt=clean_prompt,
                timestamp=utc_now_iso(),
                source_file="mcp_operator",
                archived_file="",
                delivered_to_model=False,
                resolved=False,
                origin_type="operator_mcp",
                origin_actor_id=str(origin_actor_id or "admin").strip(),
                priority="high",
                delivery_state="queued",
                delivery_policy="safe_tool_boundary",
            )
            self._requests[req.request_id] = req
            self.save()
            self.events.emit(
                EventType.LIVE_REQUEST_RECEIVED,
                f"[OPERATOR LIVE REQUEST] Queued '{req.request_id}' (actor={req.origin_actor_id}, phase={req.phase})",
                data=req.to_dict(),
                level="info",
            )
            return req, "queued"

    def get_in_flight_observer_requests(self, active_phase_id: Optional[int] = None) -> List[LiveUserRequest]:
        """Return unresolved, non-superseded observer/arbiter-originated Live Requests."""
        with self._lock:
            out: List[LiveUserRequest] = []
            for req in sorted(self._requests.values(), key=lambda x: x.timestamp):
                if not self._is_observer_origin(req):
                    continue
                if req.resolved or req.delivery_state in ("resolved", "superseded", "cancelled"):
                    continue
                if active_phase_id is not None and not self._matches_phase(req, active_phase_id):
                    continue
                out.append(req)
            return out

    def has_in_flight_observer_request(self, active_phase_id: Optional[int] = None) -> bool:
        return bool(self.get_in_flight_observer_requests(active_phase_id=active_phase_id))

    def enqueue_arbiter_request(
        self,
        *,
        prompt: str,
        phase: str | int = "active",
        request_id: Optional[str] = None,
        origin_type: str = "multi_agent_review",
        origin_actor_id: str = "arbiter",
        finding_ids: Optional[List[str]] = None,
        authority_policy_id: Optional[str] = None,
        evidence_revision_ids: Optional[List[str]] = None,
        priority: str = "medium",
        dedupe_key: Optional[str] = None,
        delivery_policy: str = "safe_tool_boundary",
        allow_multiple_in_flight: bool = False,
    ) -> Tuple[Optional[LiveUserRequest], str]:
        """
        Internal arbiter-only enqueue path.
        Strictly isolated from `user_request.json` and enforces the single-writer
        max-1-in-flight observer request invariant by default.
        """
        clean_prompt = str(prompt or "").strip()
        if not clean_prompt:
            return None, "empty_prompt"
        clean_origin = str(origin_type or "multi_agent_review").strip().lower()
        if clean_origin == "user":
            clean_origin = "multi_agent_review"
        clean_policy = str(delivery_policy or "safe_tool_boundary").strip().lower()
        if clean_policy not in ("safe_tool_boundary", "after_current_turn", "before_phase_completion", "manual"):
            clean_policy = "safe_tool_boundary"

        with self._lock:
            self._sync_from_disk_if_changed()
            if not allow_multiple_in_flight and self.has_in_flight_observer_request():
                return None, "in_flight_observer_request_exists"

            clean_dedupe = str(dedupe_key).strip() if dedupe_key else None
            if clean_dedupe:
                for existing in self._requests.values():
                    if (
                        self._is_observer_origin(existing)
                        and not existing.resolved
                        and existing.delivery_state not in ("superseded", "cancelled")
                        and existing.dedupe_key == clean_dedupe
                    ):
                        return existing, "duplicate_in_flight"

            req_id = str(
                request_id
                or f"obsreq-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
            ).strip()
            if req_id in self._requests:
                return self._requests[req_id], "duplicate_request_id"

            req = LiveUserRequest(
                request_id=req_id,
                phase=str(phase if phase is not None else "active").strip(),
                prompt=clean_prompt,
                timestamp=utc_now_iso(),
                source_file="arbiter_bridge",
                archived_file="",
                delivered_to_model=False,
                resolved=False,
                origin_type=clean_origin,
                origin_actor_id=str(origin_actor_id or "arbiter").strip(),
                finding_ids=[str(f).strip() for f in (finding_ids or []) if str(f).strip()],
                authority_policy_id=(str(authority_policy_id).strip() if authority_policy_id else None),
                evidence_revision_ids=[str(r).strip() for r in (evidence_revision_ids or []) if str(r).strip()],
                priority=str(priority or "medium").strip().lower(),
                dedupe_key=clean_dedupe,
                delivery_state="queued",
                delivery_policy=clean_policy,
            )
            self._requests[req.request_id] = req
            self.save()

            self.events.emit(
                EventType.LIVE_REQUEST_RECEIVED,
                f"[ARBITER LIVE REQUEST] Queued '{req.request_id}' (priority={req.priority}, phase={req.phase}, findings={len(req.finding_ids)})",
                data=req.to_dict(),
                level="info",
            )
            return req, "queued"

    def supersede_observer_request(self, request_id: str, *, reason: str = "stale_evidence") -> bool:
        """Mark an unresolved observer-originated request as superseded (never affects user requests)."""
        rid = str(request_id or "").strip()
        if not rid:
            return False
        with self._lock:
            req = self._requests.get(rid)
            if req is None or not self._is_observer_origin(req) or req.resolved:
                return False
            req.resolved = True
            req.resolved_at = utc_now_iso()
            req.delivery_state = "superseded"
            self.save()
            self.events.emit(
                EventType.LOG,
                f"[ARBITER LIVE REQUEST] Superseded '{rid}' (reason={reason}).",
                data={"request_id": rid, "reason": reason, "finding_ids": list(req.finding_ids)},
                level="info",
            )
            return True

    # ------------------------------------------------------------------
    # Phase Routing & Acknowledgment Gate
    # ------------------------------------------------------------------
    @staticmethod
    def _matches_phase(req: LiveUserRequest, active_phase_id: int) -> bool:
        target = req.phase.strip().lower()
        if target in ("active", "current", "*", ""):
            return True
        try:
            return int(target) == int(active_phase_id)
        except ValueError:
            return target == f"phase {active_phase_id}"

    @classmethod
    def _should_deliver_at_boundary(cls, req: LiveUserRequest, boundary: str) -> bool:
        # User-originated requests are ALWAYS delivered immediately at any boundary.
        if not cls._is_observer_origin(req):
            return True
        policy = str(req.delivery_policy or "safe_tool_boundary").strip().lower()
        b = str(boundary or "safe_tool_boundary").strip().lower()
        if policy == "manual":
            return False
        if policy == "before_phase_completion":
            return b == "before_phase_completion"
        if policy == "after_current_turn":
            return b in ("after_current_turn", "safe_tool_boundary", "before_phase_completion", "phase_start")
        # Default: safe_tool_boundary
        return b in ("safe_tool_boundary", "after_current_turn", "before_phase_completion", "phase_start")

    def get_unresolved_for_phase(self, active_phase_id: int) -> List[LiveUserRequest]:
        self.poll_once()
        with self._lock:
            return [
                r
                for r in sorted(self._requests.values(), key=lambda x: x.timestamp)
                if not r.resolved and self._matches_phase(r, active_phase_id)
            ]

    def pop_undelivered_for_phase(
        self,
        active_phase_id: int,
        *,
        boundary: str = "safe_tool_boundary",
    ) -> List[LiveUserRequest]:
        """Return unresolved requests for active_phase_id eligible at `boundary`, marking them delivered."""
        self.poll_once()
        with self._lock:
            batch: List[LiveUserRequest] = []
            for req in sorted(self._requests.values(), key=lambda x: x.timestamp):
                if (
                    not req.resolved
                    and not req.delivered_to_model
                    and self._matches_phase(req, active_phase_id)
                    and self._should_deliver_at_boundary(req, boundary)
                ):
                    req.delivered_to_model = True
                    req.delivery_state = "delivered"
                    batch.append(req)
            if batch:
                self.save()
                for req in batch:
                    self.events.emit(
                        EventType.LIVE_REQUEST_DELIVERED,
                        f"[LIVE REQUEST DELIVERED] '{req.request_id}' ({req.origin_type}) at {boundary}",
                        data={
                            "request_id": req.request_id,
                            "phase_id": active_phase_id,
                            "origin_type": req.origin_type,
                            "origin_actor_id": req.origin_actor_id,
                            "finding_ids": list(req.finding_ids),
                            "evidence_revision_ids": list(req.evidence_revision_ids),
                            "priority": req.priority,
                            "boundary": boundary,
                        },
                        level="info",
                    )
            return batch

    def reset_delivery_flags_for_phase(self, active_phase_id: int) -> None:
        """Called after context compaction so unresolved requests are cleanly re-shown in the new handoff."""
        with self._lock:
            changed = False
            for req in self._requests.values():
                if not req.resolved and self._matches_phase(req, active_phase_id):
                    req.delivered_to_model = False
                    if req.delivery_state == "delivered":
                        req.delivery_state = "queued"
                    changed = True
            if changed:
                self.save()

    def acknowledge_requests(self, active_phase_id: int, resolved_ids: List[str]) -> Tuple[List[str], List[LiveUserRequest]]:
        """
        Mark explicitly acknowledged request IDs as resolved and return:
        (accepted_ids, still_unresolved_requests_for_active_phase).
        """
        self.poll_once()
        with self._lock:
            id_set = {str(rid).strip() for rid in (resolved_ids or []) if str(rid).strip()}
            accepted: List[str] = []

            for req in self._requests.values():
                if not req.resolved and req.request_id in id_set and self._matches_phase(req, active_phase_id):
                    req.resolved = True
                    req.resolved_at = utc_now_iso()
                    req.delivery_state = "resolved"
                    accepted.append(req.request_id)

            if accepted:
                self.save()

            remaining = [
                r
                for r in sorted(self._requests.values(), key=lambda x: x.timestamp)
                if not r.resolved and self._matches_phase(r, active_phase_id)
            ]
            return accepted, remaining

    def list_all_dicts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                r.to_dict()
                for r in sorted(self._requests.values(), key=lambda x: x.timestamp)
            ]