"""
Durable, inter-process-safe Idempotency Store for LAPO MCP Contract 1.1.

Guarantees:
- Scope isolation per `(workspace_alias, actor_id, tool_name, idempotency_key)`.
- Canonical SHA-256 payload digest validation:
  - Same key + same payload digest -> replays stored final result without re-executing.
  - Same key + different payload digest -> fails closed with `idempotency_key_conflict`.
  - Concurrent duplicate in-flight request -> returns `in_progress` without double execution.
- Bounded retention (TTL + max entry cap) persisted atomically under OS file locking.
- Zero third-party dependencies (runs identically on Python >= 3.10 and `.venv_mcp`).
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from lapo.models import atomic_write_json, read_json_safe
from lapo.review.journal import shared_interprocess_lock

DEFAULT_IDEMPOTENCY_TTL_SECONDS = 24 * 3600
DEFAULT_MAX_IDEMPOTENCY_RECORDS = 2000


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


def compute_payload_digest(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of a structured request payload."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_idempotency_scope_key(
    *,
    workspace_alias: str,
    actor_id: str,
    tool_name: str,
    idempotency_key: str,
) -> str:
    """Build a collision-free scoped key for `(workspace, actor, tool, idempotency_key)`."""
    ws = str(workspace_alias or "default").strip().lower()
    actor = str(actor_id or "anonymous").strip().lower()
    tool = str(tool_name or "unknown").strip().lower()
    key = str(idempotency_key or "").strip()[:160]
    raw = json.dumps([ws, actor, tool, key], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class McpIdempotencyStore:
    """Durable, inter-process-locked idempotency registry stored in LAPO state_dir."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        ttl_seconds: int = DEFAULT_IDEMPOTENCY_TTL_SECONDS,
        max_records: int = DEFAULT_MAX_IDEMPOTENCY_RECORDS,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.store_path = self.state_dir / "mcp_idempotency.json"
        self._lock = shared_interprocess_lock(self.state_dir / ".mcp_idempotency.lock")
        self.ttl_seconds = max(60, int(ttl_seconds))
        self.max_records = max(50, int(max_records))

    def _load_locked(self) -> Dict[str, Dict[str, Any]]:
        raw = read_json_safe(self.store_path, default={})
        if isinstance(raw, dict) and isinstance(raw.get("records"), dict):
            return {
                str(k): dict(v)
                for k, v in raw["records"].items()
                if isinstance(v, dict)
            }
        return {}

    def _prune_locked(self, records: Dict[str, Dict[str, Any]], now: datetime) -> Dict[str, Dict[str, Any]]:
        active: Dict[str, Dict[str, Any]] = {}
        for k, rec in records.items():
            exp = _parse_iso(rec.get("expires_utc"))
            if exp is not None and now >= exp:
                continue
            active[k] = rec
        if len(active) > self.max_records:
            ordered = sorted(
                active.items(),
                key=lambda kv: str(kv[1].get("updated_utc") or kv[1].get("created_utc") or ""),
            )
            active = dict(ordered[-self.max_records :])
        return active

    def _save_locked(self, records: Dict[str, Dict[str, Any]]) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(
            self.store_path,
            {
                "schema_version": "1.0",
                "updated_utc": _utc_iso(),
                "records": records,
            },
        )

    def begin_or_replay(
        self,
        *,
        workspace_alias: str,
        actor_id: str,
        tool_name: str,
        idempotency_key: str,
        payload_digest: str,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """
        Atomically inspect or reserve an idempotency key.

        Returns `(status, cached_result)` where `status` is one of:
        - `"proceed"`: caller owns execution and must call `complete()` or `abort()`.
        - `"replay"`: same key + same payload already finalized; return `cached_result`.
        - `"conflict"`: same key used with a different payload digest.
        - `"in_progress"`: concurrent execution with same key + payload is still active.
        """
        scope_key = build_idempotency_scope_key(
            workspace_alias=workspace_alias,
            actor_id=actor_id,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
        )
        now = now_utc or _utc_now()
        with self._lock:
            records = self._prune_locked(self._load_locked(), now)
            existing = records.get(scope_key)
            if existing is not None:
                if str(existing.get("payload_digest") or "") != payload_digest:
                    return "conflict", None
                state = str(existing.get("state") or "")
                if state == "completed" and isinstance(existing.get("result"), dict):
                    replayed = copy.deepcopy(existing["result"])
                    replayed["idempotent_replay"] = True
                    return "replay", replayed
                if state == "in_progress":
                    return "in_progress", None

            expires = now + timedelta(seconds=self.ttl_seconds)
            records[scope_key] = {
                "state": "in_progress",
                "workspace_alias": str(workspace_alias or "default"),
                "actor_id": str(actor_id or "anonymous"),
                "tool_name": str(tool_name or ""),
                "idempotency_key": str(idempotency_key or "")[:160],
                "payload_digest": payload_digest,
                "created_utc": _utc_iso(now),
                "updated_utc": _utc_iso(now),
                "expires_utc": _utc_iso(expires),
                "result": None,
            }
            self._save_locked(records)
            return "proceed", None

    def complete(
        self,
        *,
        workspace_alias: str,
        actor_id: str,
        tool_name: str,
        idempotency_key: str,
        payload_digest: str,
        result: Mapping[str, Any],
        now_utc: Optional[datetime] = None,
    ) -> None:
        """Persist the final result for an idempotent operation."""
        scope_key = build_idempotency_scope_key(
            workspace_alias=workspace_alias,
            actor_id=actor_id,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
        )
        now = now_utc or _utc_now()
        expires = now + timedelta(seconds=self.ttl_seconds)
        with self._lock:
            records = self._prune_locked(self._load_locked(), now)
            prev = records.get(scope_key) or {}
            records[scope_key] = {
                "state": "completed",
                "workspace_alias": str(workspace_alias or "default"),
                "actor_id": str(actor_id or "anonymous"),
                "tool_name": str(tool_name or ""),
                "idempotency_key": str(idempotency_key or "")[:160],
                "payload_digest": payload_digest,
                "created_utc": str(prev.get("created_utc") or _utc_iso(now)),
                "updated_utc": _utc_iso(now),
                "expires_utc": _utc_iso(expires),
                "result": copy.deepcopy(dict(result)),
            }
            self._save_locked(records)

    def abort(
        self,
        *,
        workspace_alias: str,
        actor_id: str,
        tool_name: str,
        idempotency_key: str,
    ) -> None:
        """Release an `in_progress` reservation after an unexpected failure before completion."""
        scope_key = build_idempotency_scope_key(
            workspace_alias=workspace_alias,
            actor_id=actor_id,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
        )
        with self._lock:
            records = self._load_locked()
            existing = records.get(scope_key)
            if existing is not None and existing.get("state") == "in_progress":
                records.pop(scope_key, None)
                self._save_locked(records)
