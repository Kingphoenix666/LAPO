"""
Collaboration Lease Manager with strictly monotonic Fencing Tokens (Phase C2 — LEASE-01).

Security & concurrency invariants (ADR-001-TEAM-VSCODE §2.6 #14):
- Issues scoped leases for contested Canonical resources (especially `promotion:<workspace>`).
- Every newly issued lease receives a strictly increasing integer `fencing_token` persisted
  durably with inter-process file locking (`.leases.lock`).
- Expired leases can be safely taken over, producing a higher `fencing_token`.
- Any late write or promotion presenting an expired lease or a lower/stale `fencing_token`
  is rejected immediately (`stale_fencing_token` / `lease_expired`).
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import atomic_write_json, read_json_safe
from lapo.review.journal import shared_interprocess_lock
from lapo.team.models import parse_iso_utc, utc_now, utc_now_iso


@dataclass
class CollaborationLease:
    lease_id: str
    resource_scope: str
    owner_actor_id: str
    device_id: str
    session_id: str
    fencing_token: int
    issued_at: str
    expires_at: str
    ttl_seconds: int
    released: bool = False
    released_at: Optional[str] = None

    def is_expired(self, now_utc: Optional[datetime] = None) -> bool:
        exp = parse_iso_utc(self.expires_at)
        if exp is None:
            return True
        return (now_utc or utc_now()) >= exp

    def is_active(self, now_utc: Optional[datetime] = None) -> bool:
        return (not self.released) and (not self.is_expired(now_utc=now_utc))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "CollaborationLease":
        return cls(
            lease_id=str(raw.get("lease_id") or ""),
            resource_scope=str(raw.get("resource_scope") or ""),
            owner_actor_id=str(raw.get("owner_actor_id") or ""),
            device_id=str(raw.get("device_id") or ""),
            session_id=str(raw.get("session_id") or ""),
            fencing_token=int(raw.get("fencing_token") or 0),
            issued_at=str(raw.get("issued_at") or utc_now_iso()),
            expires_at=str(raw.get("expires_at") or utc_now_iso()),
            ttl_seconds=int(raw.get("ttl_seconds") or 120),
            released=bool(raw.get("released", False)),
            released_at=str(raw["released_at"]) if raw.get("released_at") else None,
        )


class CollaborationLeaseManager:
    """Durable, inter-process locked lease manager with monotonic fencing tokens."""

    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.state_dir / "leases.json"
        self.lock_path = self.state_dir / ".leases.lock"
        self._lock = threading.RLock()

    def _load_locked(self) -> Dict[str, Any]:
        raw = read_json_safe(self.state_path, default=None)
        if not isinstance(raw, dict):
            return {
                "schema_version": 1,
                "last_fencing_token": 0,
                "highest_by_scope": {},
                "leases": {},
            }
        raw.setdefault("schema_version", 1)
        raw["last_fencing_token"] = int(raw.get("last_fencing_token") or 0)
        if not isinstance(raw.get("highest_by_scope"), dict):
            raw["highest_by_scope"] = {}
        if not isinstance(raw.get("leases"), dict):
            raw["leases"] = {}
        return raw

    def _save_locked(self, data: Dict[str, Any]) -> None:
        data["updated_utc"] = utc_now_iso()
        atomic_write_json(self.state_path, data)

    def acquire_lease(
        self,
        *,
        resource_scope: str,
        owner_actor_id: str,
        device_id: str = "",
        session_id: str = "",
        ttl_seconds: int = 120,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        scope_key = str(resource_scope or "").strip()
        if not scope_key:
            return {"ok": False, "status": "invalid_request", "error": "resource_scope is required."}
        owner = str(owner_actor_id or "").strip()
        if not owner:
            return {"ok": False, "status": "invalid_request", "error": "owner_actor_id is required."}

        eff_ttl = max(5, min(int(ttl_seconds or 120), 3600))
        now = now_utc or utc_now()

        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_locked()
            existing_raw = state["leases"].get(scope_key)
            if isinstance(existing_raw, dict):
                existing = CollaborationLease.from_dict(existing_raw)
                if existing.is_active(now_utc=now):
                    return {
                        "ok": False,
                        "status": "lease_held",
                        "error": (
                            f"Resource '{scope_key}' is currently leased by '{existing.owner_actor_id}' "
                            f"(session={existing.session_id}, fencing_token={existing.fencing_token}) "
                            f"until {existing.expires_at}."
                        ),
                        "holder": existing.to_dict(),
                    }

            next_token = int(state["last_fencing_token"]) + 1
            prev_scope_high = int(state["highest_by_scope"].get(scope_key) or 0)
            if next_token <= prev_scope_high:
                next_token = prev_scope_high + 1

            lease = CollaborationLease(
                lease_id=f"lease_{secrets.token_hex(8)}",
                resource_scope=scope_key,
                owner_actor_id=owner,
                device_id=str(device_id or "").strip(),
                session_id=str(session_id or "").strip(),
                fencing_token=next_token,
                issued_at=now.isoformat(),
                expires_at=(now + timedelta(seconds=eff_ttl)).isoformat(),
                ttl_seconds=eff_ttl,
                released=False,
                released_at=None,
            )
            state["last_fencing_token"] = next_token
            state["highest_by_scope"][scope_key] = next_token
            state["leases"][scope_key] = lease.to_dict()
            self._save_locked(state)
            return {"ok": True, "status": "acquired", "lease": lease.to_dict()}

    def renew_lease(
        self,
        *,
        resource_scope: str,
        lease_id: str,
        fencing_token: int,
        owner_actor_id: str,
        ttl_seconds: int = 120,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        scope_key = str(resource_scope or "").strip()
        eff_ttl = max(5, min(int(ttl_seconds or 120), 3600))
        now = now_utc or utc_now()

        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_locked()
            raw = state["leases"].get(scope_key)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "lease_not_found", "error": f"No lease exists for '{scope_key}'."}
            lease = CollaborationLease.from_dict(raw)
            if lease.lease_id != lease_id or lease.fencing_token != int(fencing_token):
                return {"ok": False, "status": "stale_fencing_token", "error": "Lease ID or fencing_token does not match active lease."}
            if lease.owner_actor_id != owner_actor_id:
                return {"ok": False, "status": "lease_owner_mismatch", "error": "Lease belongs to another actor."}
            if lease.released:
                return {"ok": False, "status": "lease_released", "error": "Lease was already released."}
            if lease.is_expired(now_utc=now):
                return {"ok": False, "status": "lease_expired", "error": "Lease has already expired."}

            lease.expires_at = (now + timedelta(seconds=eff_ttl)).isoformat()
            lease.ttl_seconds = eff_ttl
            state["leases"][scope_key] = lease.to_dict()
            self._save_locked(state)
            return {"ok": True, "status": "renewed", "lease": lease.to_dict()}

    def validate_fencing_token(
        self,
        *,
        resource_scope: str,
        fencing_token: int,
        owner_actor_id: Optional[str] = None,
        session_id: Optional[str] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[bool, str]:
        """
        Fail-closed validation of a presented `fencing_token` before any Canonical mutation.
        Rejects stale/lower tokens, expired leases, released leases, and mismatched owners.
        """
        scope_key = str(resource_scope or "").strip()
        presented = int(fencing_token or 0)
        now = now_utc or utc_now()

        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_locked()
            highest = int(state["highest_by_scope"].get(scope_key) or 0)
            if presented <= 0 or presented < highest:
                return (
                    False,
                    f"stale_fencing_token: presented={presented} < highest_issued={highest} for '{scope_key}'.",
                )
            raw = state["leases"].get(scope_key)
            if not isinstance(raw, dict):
                return False, f"lease_not_found: no active lease for '{scope_key}'."
            lease = CollaborationLease.from_dict(raw)
            if lease.fencing_token != presented:
                return (
                    False,
                    f"stale_fencing_token: presented={presented} != active={lease.fencing_token}.",
                )
            if lease.released:
                return False, "lease_released: lease has already been released."
            if lease.is_expired(now_utc=now):
                return False, f"lease_expired: lease '{lease.lease_id}' expired at {lease.expires_at}."
            if owner_actor_id is not None and lease.owner_actor_id != owner_actor_id:
                return False, f"lease_owner_mismatch: expected '{lease.owner_actor_id}', got '{owner_actor_id}'."
            if session_id is not None and lease.session_id and lease.session_id != session_id:
                return False, f"lease_session_mismatch: expected '{lease.session_id}', got '{session_id}'."
            return True, "valid"

    def release_lease(
        self,
        *,
        resource_scope: str,
        lease_id: Optional[str] = None,
        fencing_token: Optional[int] = None,
        owner_actor_id: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        scope_key = str(resource_scope or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_locked()
            raw = state["leases"].get(scope_key)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "lease_not_found", "error": f"No lease exists for '{scope_key}'."}
            lease = CollaborationLease.from_dict(raw)
            if not force:
                if lease_id and lease.lease_id != lease_id:
                    return {"ok": False, "status": "lease_mismatch", "error": "Lease ID mismatch."}
                if fencing_token is not None and lease.fencing_token != int(fencing_token):
                    return {"ok": False, "status": "stale_fencing_token", "error": "Fencing token mismatch."}
                if owner_actor_id and lease.owner_actor_id != owner_actor_id:
                    return {"ok": False, "status": "lease_owner_mismatch", "error": "Owner mismatch."}
            lease.released = True
            lease.released_at = utc_now_iso()
            state["leases"][scope_key] = lease.to_dict()
            self._save_locked(state)
            return {"ok": True, "status": "released", "lease": lease.to_dict()}

    def list_leases(self, *, now_utc: Optional[datetime] = None) -> List[Dict[str, Any]]:
        now = now_utc or utc_now()
        with self._lock:
            state = self._load_locked()
            out: List[Dict[str, Any]] = []
            for scope_key in sorted(state["leases"].keys()):
                raw = state["leases"][scope_key]
                if not isinstance(raw, dict):
                    continue
                lease = CollaborationLease.from_dict(raw)
                d = lease.to_dict()
                d["active"] = lease.is_active(now_utc=now)
                d["expired"] = lease.is_expired(now_utc=now)
                out.append(d)
            return out
