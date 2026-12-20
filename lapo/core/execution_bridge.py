"""
Hardened State-Directory Execution Control Bridge for LAPO Contract 1.1.

Provides a strictly schema-validated, symlink-checked, inter-process-locked IPC
channel between an authenticated MCP/VS Code control surface and the owning LAPO
Orchestrator process (Desktop GUI or Headless CLI).

Security invariants:
- Strictly confined to `<state_dir>/execution_bridge/`; rejects symlinks/reparse escapes.
- Closed command enum (`start`, `pause`, `resume`, `stop`); never accepts shell strings.
- Every command carries `request_id`, `actor_id`, `device_id`, `issued_at`, `expires_at`,
  monotonic `seq`, and `idempotency_key` for single-execution deduplication.
- Single-executor ownership record prevents `start` from spawning parallel Executors.
- Zero third-party dependencies (runs identically on Python >= 3.10 and `.venv_mcp`).
"""

from __future__ import annotations

import copy
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.models import atomic_write_json, read_json_safe
from lapo.review.journal import shared_interprocess_lock
from lapo.tools.workspace_security import check_no_symlink_escape

ALLOWED_EXECUTION_COMMANDS = frozenset({"start", "pause", "resume", "stop"})
DEFAULT_COMMAND_TTL_SECONDS = 120
MAX_STORED_COMMANDS = 500


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    return (dt or _utc_now()).isoformat()


def _parse_iso(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not str(raw).strip():
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ExecutionBridge:
    """Inter-process-locked command & status bridge for LAPO Executor lifecycle control."""

    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.bridge_dir = self.state_dir / "execution_bridge"
        self.commands_path = self.bridge_dir / "commands.json"
        self.status_path = self.bridge_dir / "status.json"
        self._lock = shared_interprocess_lock(self.bridge_dir / ".exec_bridge.lock")

    def _ensure_safe_dir_locked(self) -> None:
        self.bridge_dir.mkdir(parents=True, exist_ok=True)
        check_no_symlink_escape(self.state_dir, self.bridge_dir)
        for target in (self.commands_path, self.status_path):
            if target.exists() or target.is_symlink():
                check_no_symlink_escape(self.bridge_dir, target)

    def _load_commands_locked(self) -> Dict[str, Any]:
        raw = read_json_safe(self.commands_path, default=None)
        if isinstance(raw, dict) and isinstance(raw.get("commands"), list):
            return {
                "schema_version": "1.0",
                "last_seq": int(raw.get("last_seq") or 0),
                "commands": [dict(c) for c in raw["commands"] if isinstance(c, dict)],
            }
        return {"schema_version": "1.0", "last_seq": 0, "commands": []}

    def _save_commands_locked(self, data: Dict[str, Any]) -> None:
        if len(data["commands"]) > MAX_STORED_COMMANDS:
            data["commands"] = data["commands"][-MAX_STORED_COMMANDS:]
        atomic_write_json(self.commands_path, data)

    def _load_status_locked(self) -> Dict[str, Any]:
        raw = read_json_safe(self.status_path, default=None)
        if isinstance(raw, dict):
            return dict(raw)
        return {
            "schema_version": "1.0",
            "state": "idle",
            "owner_pid": None,
            "run_id": None,
            "active_phase_id": None,
            "updated_utc": None,
        }

    def read_status(self) -> Dict[str, Any]:
        """Return the latest atomic Executor lifecycle status snapshot."""
        with self._lock:
            self._ensure_safe_dir_locked()
            return copy.deepcopy(self._load_status_locked())

    def acquire_executor_ownership(
        self,
        *,
        run_id: str,
        owner_pid: Optional[int] = None,
        active_phase_id: Optional[int] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Claim single-executor ownership before starting an Orchestrator loop."""
        pid = int(owner_pid if owner_pid is not None else os.getpid())
        with self._lock:
            self._ensure_safe_dir_locked()
            st = self._load_status_locked()
            cur_state = str(st.get("state") or "idle").lower()
            cur_pid = st.get("owner_pid")
            if cur_state in ("running", "paused") and cur_pid is not None and int(cur_pid) != pid:
                return False, copy.deepcopy(st)
            st.update(
                {
                    "schema_version": "1.0",
                    "state": "running",
                    "owner_pid": pid,
                    "run_id": str(run_id or ""),
                    "active_phase_id": active_phase_id,
                    "updated_utc": _utc_iso(),
                }
            )
            atomic_write_json(self.status_path, st)
            return True, copy.deepcopy(st)

    def write_status(
        self,
        *,
        state: str,
        owner_pid: Optional[int] = None,
        run_id: Optional[str] = None,
        active_phase_id: Optional[int] = None,
        detail: str = "",
    ) -> Dict[str, Any]:
        """Atomically update Executor lifecycle status."""
        clean_state = str(state or "idle").strip().lower()
        if clean_state not in ("idle", "running", "paused", "stopping", "completed", "error"):
            raise ValueError(f"Unsupported execution status state: {state!r}")
        with self._lock:
            self._ensure_safe_dir_locked()
            st = self._load_status_locked()
            st["schema_version"] = "1.0"
            st["state"] = clean_state
            if owner_pid is not None or clean_state in ("idle", "completed", "error"):
                st["owner_pid"] = owner_pid if clean_state not in ("idle", "completed", "error") else None
            if run_id is not None:
                st["run_id"] = str(run_id)
            if active_phase_id is not None:
                st["active_phase_id"] = int(active_phase_id)
            st["detail"] = str(detail or "")[:240]
            st["updated_utc"] = _utc_iso()
            atomic_write_json(self.status_path, st)
            return copy.deepcopy(st)

    def issue_command(
        self,
        *,
        command: str,
        actor_id: str,
        device_id: str = "",
        reason: str = "",
        idempotency_key: Optional[str] = None,
        ttl_seconds: int = DEFAULT_COMMAND_TTL_SECONDS,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Enqueue a schema-validated, deduplicated control command for the owning Executor."""
        clean_cmd = str(command or "").strip().lower()
        if clean_cmd not in ALLOWED_EXECUTION_COMMANDS:
            return {
                "ok": False,
                "status": "invalid_command",
                "error": f"Unsupported execution command {command!r}. Allowed: {sorted(ALLOWED_EXECUTION_COMMANDS)}.",
            }
        clean_actor = str(actor_id or "").strip()
        if not clean_actor:
            return {"ok": False, "status": "invalid_request", "error": "actor_id is required."}

        now = now_utc or _utc_now()
        clean_idem = str(idempotency_key or "").strip()[:160]
        clean_reason = str(reason or "").strip()[:240]
        ttl = max(5, min(int(ttl_seconds), 3600))

        with self._lock:
            self._ensure_safe_dir_locked()
            status = self._load_status_locked()
            data = self._load_commands_locked()

            if clean_idem:
                for existing in reversed(data["commands"]):
                    if (
                        existing.get("actor_id") == clean_actor
                        and existing.get("idempotency_key") == clean_idem
                    ):
                        if existing.get("command") != clean_cmd:
                            return {
                                "ok": False,
                                "status": "idempotency_key_conflict",
                                "error": "idempotency_key was already used for a different execution command.",
                            }
                        return {
                            "ok": True,
                            "status": str(existing.get("status") or "queued"),
                            "idempotent_replay": True,
                            "command_record": copy.deepcopy(existing),
                            "executor_status": copy.deepcopy(status),
                        }

            # Single-executor guard: refuse duplicate `start` while an Executor is active.
            if clean_cmd == "start" and str(status.get("state") or "idle") in ("running", "paused"):
                return {
                    "ok": False,
                    "status": "executor_already_running",
                    "error": (
                        f"Executor is already active (state={status.get('state')}, "
                        f"owner_pid={status.get('owner_pid')}). Cannot spawn parallel Executor."
                    ),
                    "executor_status": copy.deepcopy(status),
                }

            seq = int(data["last_seq"]) + 1
            req_id = f"execmd_{seq:06d}_{uuid.uuid4().hex[:8]}"
            rec = {
                "request_id": req_id,
                "seq": seq,
                "command": clean_cmd,
                "actor_id": clean_actor,
                "device_id": str(device_id or "").strip()[:80],
                "reason": clean_reason,
                "idempotency_key": clean_idem or None,
                "issued_at": _utc_iso(now),
                "expires_at": _utc_iso(now + timedelta(seconds=ttl)),
                "status": "queued",
                "acked_at": None,
                "outcome": None,
            }
            data["last_seq"] = seq
            data["commands"].append(rec)
            self._save_commands_locked(data)
            return {
                "ok": True,
                "status": "queued",
                "command_record": copy.deepcopy(rec),
                "executor_status": copy.deepcopy(status),
            }

    def poll_pending_commands(
        self,
        *,
        owner_pid: Optional[int] = None,
        now_utc: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """
        Return valid unexpired queued commands for the owning Executor process.
        Marks expired commands cleanly as `expired` without executing them.
        """
        now = now_utc or _utc_now()
        with self._lock:
            self._ensure_safe_dir_locked()
            if owner_pid is not None:
                st = self._load_status_locked()
                cur_owner = st.get("owner_pid")
                if cur_owner is not None and int(cur_owner) != int(owner_pid):
                    return []
            data = self._load_commands_locked()
            changed = False
            pending: List[Dict[str, Any]] = []
            for rec in data["commands"]:
                if rec.get("status") != "queued":
                    continue
                exp = _parse_iso(rec.get("expires_at"))
                if exp is not None and now >= exp:
                    rec["status"] = "expired"
                    rec["acked_at"] = _utc_iso(now)
                    rec["outcome"] = "expired_before_consumption"
                    changed = True
                    continue
                pending.append(copy.deepcopy(rec))
            if changed:
                self._save_commands_locked(data)
            return pending

    def ack_command(
        self,
        request_id: str,
        *,
        outcome: str = "executed",
        detail: str = "",
        now_utc: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Mark a queued command as consumed exactly once."""
        rid = str(request_id or "").strip()
        if not rid:
            return None
        now = now_utc or _utc_now()
        with self._lock:
            self._ensure_safe_dir_locked()
            data = self._load_commands_locked()
            for rec in data["commands"]:
                if rec.get("request_id") == rid:
                    if rec.get("status") != "queued":
                        return copy.deepcopy(rec)
                    rec["status"] = "consumed"
                    rec["acked_at"] = _utc_iso(now)
                    rec["outcome"] = str(outcome or "executed")[:120]
                    if detail:
                        rec["detail"] = str(detail)[:240]
                    self._save_commands_locked(data)
                    return copy.deepcopy(rec)
            return None
