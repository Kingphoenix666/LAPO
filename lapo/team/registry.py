"""
Thread-safe & inter-process locked TeamHub Registry for LAPO Phase C1:
- Single-use short-lived Invite Codes (`lapo-invite://v1?...`) with hashed pairing tokens
- Dedicated Member & Device lifecycle bound to LAPO's encrypted `CredentialStore` (`mcp_tokens`)
- Immediate revocation of devices, members, and invites (propagates immediately to MCP & SSE)
- Live Presence Heartbeat (`connected` / `idle` / `disconnected`)
- Append-only secret-free audit log (`team_audit.jsonl`)
- Strict Phase C1 Observer-only remote invariant (zero Remote Write via TeamHub in C1)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from lapo.config import atomic_write_json, read_json_safe
from lapo.mcp.credentials import CredentialStore, _resolve_lapo_data_dir, get_default_credential_vault_path
from lapo.mcp.http_auth import generate_bearer_token
from lapo.mcp.identities import DEFAULT_OBSERVER_PERMISSIONS, MCP_ROLE_OBSERVER
from lapo.mcp.policies import normalize_identifier
from lapo.review.journal import shared_interprocess_lock
from lapo.team.models import (
    LLM_EGRESS_LOCAL_ONLY,
    PHASE_C1_REMOTE_ROLES,
    PRESENCE_CONNECTED,
    PRESENCE_DISCONNECTED,
    PRESENCE_IDLE,
    TEAM_HUB_SCHEMA_VERSION,
    TEAM_INVITE_VERSION,
    TeamConfig,
    TeamDeviceRecord,
    TeamInviteRecord,
    TeamMemberRecord,
    decode_invite_code,
    encode_invite_code,
    parse_iso_utc,
    utc_now,
    utc_now_iso,
    validate_llm_egress_policy,
)
from lapo.team.tls import PinnedTlsHttpClient


def get_default_team_dir() -> Path:
    """Canonical out-of-workspace storage root for TeamHub state."""
    return (_resolve_lapo_data_dir() / "team").resolve()


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class TeamHubManager:
    """
    Authoritative TeamHub Host controller managing Invites, Members, Devices,
    Vault Credentials, Presence Heartbeats, and Audit Logs.
    """

    def __init__(
        self,
        team_dir: Optional[str | Path] = None,
        *,
        credential_vault_path: Optional[str | Path] = None,
        config: Optional[TeamConfig] = None,
    ) -> None:
        self.team_dir: Path = (
            Path(team_dir).expanduser().resolve() if team_dir is not None else get_default_team_dir()
        )
        self.team_dir.mkdir(parents=True, exist_ok=True)
        self.state_path: Path = self.team_dir / "team_hub.json"
        self.lock_path: Path = self.team_dir / ".team_hub.lock"
        self.audit_log_path: Path = self.team_dir / "team_audit.jsonl"
        self.credential_vault_path: Path = (
            Path(credential_vault_path).expanduser().resolve()
            if credential_vault_path is not None
            else get_default_credential_vault_path()
        )
        self.config: TeamConfig = config or TeamConfig()
        self._lock = threading.RLock()

    def _open_vault(self) -> CredentialStore:
        return CredentialStore(self.credential_vault_path)

    def _default_state(self) -> Dict[str, Any]:
        return {
            "schema_version": TEAM_HUB_SCHEMA_VERSION,
            "updated_utc": utc_now_iso(),
            "members": {},
            "devices": {},
            "invites": {},
        }

    def _load_state_locked(self) -> Dict[str, Any]:
        raw = read_json_safe(self.state_path, default=None)
        base = self._default_state()
        if isinstance(raw, dict):
            for key in ("members", "devices", "invites"):
                if isinstance(raw.get(key), dict):
                    base[key] = dict(raw[key])
            if raw.get("updated_utc"):
                base["updated_utc"] = str(raw["updated_utc"])
        return base

    def _save_state_locked(self, state: Dict[str, Any]) -> None:
        state["schema_version"] = TEAM_HUB_SCHEMA_VERSION
        state["updated_utc"] = utc_now_iso()
        atomic_write_json(self.state_path, state)

    def _append_audit_locked(
        self,
        *,
        action: str,
        actor_id: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        entry = {
            "timestamp_utc": utc_now_iso(),
            "action": str(action),
            "actor_id": str(actor_id or "local:owner"),
            "details": dict(details or {}),
        }
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------
    # Single-Use Invite Lifecycle
    # ------------------------------------------------------------------
    def create_invite(
        self,
        *,
        host: str,
        port: int,
        cert_sha256: str = "",
        scheme: str = "https",
        mcp_path: str = "/mcp",
        display_name_hint: str = "",
        role: str = MCP_ROLE_OBSERVER,
        allowed_workspaces: Sequence[str] = (),
        llm_egress_policy: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        created_by: str = "local:owner",
    ) -> Dict[str, Any]:
        """
        Generate a single-use short-lived Invite Code (`lapo-invite://v1?data=...`).
        Stores ONLY the SHA-256 hash of `pairing_token` on disk.
        In Phase C1, remote invites are strictly locked to `role='observer'` (zero Remote Write).
        """
        clean_role = str(role or MCP_ROLE_OBSERVER).strip().lower()
        if clean_role not in PHASE_C1_REMOTE_ROLES:
            raise ValueError(
                f"Phase C1 TeamHub invites are strictly Observer-only (got role={role!r}). "
                "Remote write requires Phase C2 isolated sessions."
            )
        eff_scheme = str(scheme or "https").strip().lower()
        clean_pin = str(cert_sha256 or "").strip().lower().replace(":", "")
        if eff_scheme == "https" and len(clean_pin) != 64:
            raise ValueError("HTTPS TeamHub invite requires a valid 64-hex-char SHA-256 certificate fingerprint.")

        eff_egress = validate_llm_egress_policy(llm_egress_policy or self.config.default_llm_egress_policy)
        eff_ttl = max(60, min(int(ttl_seconds or self.config.invite_ttl_seconds), 86400))
        norm_ws = [
            normalize_identifier(w, fallback="").lower()
            for w in (allowed_workspaces or ())
            if str(w or "").strip()
        ]
        norm_ws = list(dict.fromkeys(w for w in norm_ws if w))

        now = utc_now()
        expires_iso = (now + timedelta(seconds=eff_ttl)).isoformat()
        invite_id = f"inv_{secrets.token_hex(8)}"
        pairing_token = secrets.token_urlsafe(32)

        rec = TeamInviteRecord(
            invite_id=invite_id,
            token_hash=_sha256_hex(pairing_token),
            role=clean_role,
            display_name_hint=str(display_name_hint or "").strip()[:80],
            allowed_workspaces=norm_ws,
            llm_egress_policy=eff_egress,
            created_by=str(created_by or "local:owner"),
            created_utc=now.isoformat(),
            expires_utc=expires_iso,
        )

        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            state["invites"][invite_id] = rec.to_storage_dict()
            self._save_state_locked(state)
            self._append_audit_locked(
                action="invite_created",
                actor_id=created_by,
                details={
                    "invite_id": invite_id,
                    "role": clean_role,
                    "allowed_workspaces": norm_ws,
                    "llm_egress_policy": eff_egress,
                    "expires_utc": expires_iso,
                },
            )

        wire_payload = {
            "v": TEAM_INVITE_VERSION,
            "scheme": eff_scheme,
            "host": str(host).strip(),
            "port": int(port),
            "mcp_path": "/" + str(mcp_path or "/mcp").strip().lstrip("/"),
            "cert_sha256": clean_pin,
            "invite_id": invite_id,
            "pairing_token": pairing_token,
            "role": clean_role,
            "llm_egress_policy": eff_egress,
            "allowed_workspaces": norm_ws,
            "expires_utc": expires_iso,
        }
        invite_uri = encode_invite_code(wire_payload)
        return {
            "ok": True,
            "invite": rec.to_safe_dict(),
            "invite_uri": invite_uri,
            "pairing_token": pairing_token,
        }

    def redeem_invite(
        self,
        *,
        invite_id: str,
        pairing_token: str,
        device_name: str = "Remote LAPO Client",
        display_name: str = "",
        client_ip: str = "",
        cert_fingerprint: str = "",
    ) -> Dict[str, Any]:
        """
        Atomically validate and consume a single-use Invite Code.
        Immediately invalidates the pairing token and issues a dedicated non-legacy
        `device_id` + `device_token` stored in `CredentialStore` (`mcp_tokens`).
        """
        clean_id = str(invite_id or "").strip()
        clean_tok = str(pairing_token or "").strip()
        if not clean_id or not clean_tok:
            return {"ok": False, "status": "invalid_request", "error": "invite_id and pairing_token are required."}

        provided_hash = _sha256_hex(clean_tok)
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            raw_inv = state["invites"].get(clean_id)
            if not isinstance(raw_inv, dict):
                return {"ok": False, "status": "invite_not_found", "error": "Invite code is invalid or unknown."}

            inv = TeamInviteRecord.from_dict(raw_inv)
            if inv.revoked:
                return {"ok": False, "status": "invite_revoked", "error": "Invite code has been revoked."}
            if inv.used:
                return {
                    "ok": False,
                    "status": "invite_already_used",
                    "error": "Invite code has already been redeemed (single-use only).",
                }
            if inv.is_expired():
                return {"ok": False, "status": "invite_expired", "error": "Invite code has expired."}
            if not hmac.compare_digest(provided_hash, inv.token_hash):
                return {"ok": False, "status": "invalid_pairing_token", "error": "Pairing token verification failed."}

            # Strictly enforce Phase C1 Observer-only remote role
            eff_role = MCP_ROLE_OBSERVER
            now_iso = utc_now_iso()
            member_slug = normalize_identifier(
                display_name or inv.display_name_hint or "member",
                fallback="member",
                max_len=24,
            ).lower()
            member_id = f"mem_{member_slug}_{secrets.token_hex(4)}"
            device_id = f"dev_{secrets.token_hex(6)}"
            # Canonical actor_id format: `observer:<member_id>` so all existing ReviewRoom/MCP rules apply seamlessly
            actor_id = f"observer:{member_id}"
            token_key_id = f"team_{device_id}"
            raw_device_token = generate_bearer_token()

            # Persist dedicated non-legacy device credential into LAPO's encrypted CredentialStore
            vault = self._open_vault()
            cred_rec = vault.set_secret(
                "mcp_tokens",
                token_key_id,
                raw_device_token,
                metadata={
                    "actor_id": actor_id,
                    "role": eff_role,
                    "display_name": str(display_name or inv.display_name_hint or member_id).strip()[:80],
                    "provider_hint": "team_member",
                    "member_id": member_id,
                    "device_id": device_id,
                    "device_name": str(device_name or "Remote LAPO Client").strip()[:80],
                    "allowed_workspaces": list(inv.allowed_workspaces),
                    "permissions": list(DEFAULT_OBSERVER_PERMISSIONS),
                    "llm_egress_policy": inv.llm_egress_policy,
                    "enabled": True,
                },
                actor=f"team_pair:{clean_id}",
            )

            member = TeamMemberRecord(
                member_id=member_id,
                display_name=str(display_name or inv.display_name_hint or member_id).strip()[:80],
                role=eff_role,
                allowed_workspaces=list(inv.allowed_workspaces),
                llm_egress_policy=inv.llm_egress_policy,
                enabled=True,
                revoked=False,
                created_utc=now_iso,
            )
            device = TeamDeviceRecord(
                device_id=device_id,
                member_id=member_id,
                device_name=str(device_name or "Remote LAPO Client").strip()[:80],
                actor_id=actor_id,
                token_key_id=token_key_id,
                token_fingerprint=cred_rec.fingerprint,
                cert_fingerprint=str(cert_fingerprint or ""),
                issued_utc=now_iso,
                last_seen_utc=now_iso,
                client_ip=str(client_ip or ""),
                revoked=False,
            )

            # Immediately invalidate single-use invite token
            inv.used = True
            inv.used_utc = now_iso
            inv.used_by_member_id = member_id
            inv.used_by_device_id = device_id
            inv.token_hash = ""

            state["invites"][clean_id] = inv.to_storage_dict()
            state["members"][member_id] = member.to_dict()
            state["devices"][device_id] = device.to_dict()
            self._save_state_locked(state)
            self._append_audit_locked(
                action="invite_redeemed",
                actor_id=actor_id,
                details={
                    "invite_id": clean_id,
                    "member_id": member_id,
                    "device_id": device_id,
                    "device_name": device.device_name,
                    "role": eff_role,
                    "token_fingerprint": cred_rec.fingerprint,
                    "client_ip": client_ip,
                },
            )

        return {
            "ok": True,
            "status": "paired",
            "member_id": member_id,
            "device_id": device_id,
            "actor_id": actor_id,
            "role": eff_role,
            "device_token": raw_device_token,
            "token_fingerprint": cred_rec.fingerprint,
            "allowed_workspaces": list(inv.allowed_workspaces),
            "llm_egress_policy": inv.llm_egress_policy,
            "mode": "observer_only_c1",
        }

    # ------------------------------------------------------------------
    # Immediate Revocation (Device / Member / Invite)
    # ------------------------------------------------------------------
    def revoke_invite(self, invite_id: str, *, actor_id: str = "local:owner", reason: str = "") -> Dict[str, Any]:
        clean_id = str(invite_id or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            raw = state["invites"].get(clean_id)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "not_found", "error": f"Invite '{clean_id}' not found."}
            inv = TeamInviteRecord.from_dict(raw)
            inv.revoked = True
            inv.revoked_utc = utc_now_iso()
            inv.token_hash = ""
            state["invites"][clean_id] = inv.to_storage_dict()
            self._save_state_locked(state)
            self._append_audit_locked(
                action="invite_revoked",
                actor_id=actor_id,
                details={"invite_id": clean_id, "reason": str(reason or "")[:240]},
            )
            return {"ok": True, "status": "revoked", "invite_id": clean_id}

    def revoke_device(self, device_id: str, *, actor_id: str = "local:owner", reason: str = "") -> Dict[str, Any]:
        clean_id = str(device_id or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            raw = state["devices"].get(clean_id)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "not_found", "error": f"Device '{clean_id}' not found."}
            dev = TeamDeviceRecord.from_dict(raw)
            dev.revoked = True
            dev.revoked_utc = utc_now_iso()
            dev.revoke_reason = str(reason or "revoked_by_owner")[:240]
            state["devices"][clean_id] = dev.to_dict()
            self._save_state_locked(state)

            vault_revoked = False
            if dev.token_key_id:
                try:
                    vault_revoked = self._open_vault().revoke_secret(
                        "mcp_tokens",
                        dev.token_key_id,
                        reason=dev.revoke_reason,
                        actor=actor_id,
                    )
                except Exception:
                    vault_revoked = False

            self._append_audit_locked(
                action="device_revoked",
                actor_id=actor_id,
                details={
                    "device_id": clean_id,
                    "member_id": dev.member_id,
                    "token_key_id": dev.token_key_id,
                    "vault_revoked": vault_revoked,
                    "reason": dev.revoke_reason,
                },
            )
            return {
                "ok": True,
                "status": "revoked",
                "device_id": clean_id,
                "member_id": dev.member_id,
                "vault_revoked": vault_revoked,
            }

    def revoke_member(self, member_id: str, *, actor_id: str = "local:owner", reason: str = "") -> Dict[str, Any]:
        clean_id = str(member_id or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            raw_mem = state["members"].get(clean_id)
            if not isinstance(raw_mem, dict):
                return {"ok": False, "status": "not_found", "error": f"Member '{clean_id}' not found."}
            mem = TeamMemberRecord.from_dict(raw_mem)
            now_iso = utc_now_iso()
            clean_reason = str(reason or "member_revoked_by_owner")[:240]
            mem.revoked = True
            mem.enabled = False
            mem.revoked_utc = now_iso
            mem.revoke_reason = clean_reason
            state["members"][clean_id] = mem.to_dict()

            vault = self._open_vault()
            revoked_devices: List[str] = []
            for dev_id, raw_dev in list(state["devices"].items()):
                if not isinstance(raw_dev, dict):
                    continue
                dev = TeamDeviceRecord.from_dict(raw_dev)
                if dev.member_id != clean_id:
                    continue
                dev.revoked = True
                dev.revoked_utc = now_iso
                dev.revoke_reason = clean_reason
                state["devices"][dev_id] = dev.to_dict()
                revoked_devices.append(dev_id)
                if dev.token_key_id:
                    try:
                        vault.revoke_secret("mcp_tokens", dev.token_key_id, reason=clean_reason, actor=actor_id)
                    except Exception:
                        pass

            self._save_state_locked(state)
            self._append_audit_locked(
                action="member_revoked",
                actor_id=actor_id,
                details={
                    "member_id": clean_id,
                    "revoked_devices": revoked_devices,
                    "reason": clean_reason,
                },
            )
            return {
                "ok": True,
                "status": "revoked",
                "member_id": clean_id,
                "revoked_devices": revoked_devices,
            }

    def delete_device(self, device_id: str, *, actor_id: str = "local:owner", reason: str = "") -> Dict[str, Any]:
        """Revoke/delete the device's Vault token first, then remove the device row from `team_hub.json` (audit log preserved)."""
        clean_id = str(device_id or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            raw = state["devices"].pop(clean_id, None)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "not_found", "error": f"Device '{clean_id}' not found."}
            dev = TeamDeviceRecord.from_dict(raw)
            clean_reason = str(reason or "deleted_by_owner")[:240]
            vault_cleaned = False
            if dev.token_key_id:
                try:
                    vault = self._open_vault()
                    vault.revoke_secret("mcp_tokens", dev.token_key_id, reason=clean_reason, actor=actor_id)
                    vault_cleaned = vault.delete_secret("mcp_tokens", dev.token_key_id, actor=actor_id)
                except Exception:
                    vault_cleaned = False

            # Clean up parent member record if it has no remaining devices
            member_removed = False
            if dev.member_id and not any(
                isinstance(d, dict) and str(d.get("member_id") or "") == dev.member_id
                for d in state["devices"].values()
            ):
                if state["members"].pop(dev.member_id, None) is not None:
                    member_removed = True

            self._save_state_locked(state)
            self._append_audit_locked(
                action="device_deleted",
                actor_id=actor_id,
                details={
                    "device_id": clean_id,
                    "member_id": dev.member_id,
                    "member_removed": member_removed,
                    "vault_cleaned": vault_cleaned,
                    "reason": clean_reason,
                },
            )
            return {
                "ok": True,
                "status": "deleted",
                "device_id": clean_id,
                "member_id": dev.member_id,
                "member_removed": member_removed,
                "vault_cleaned": vault_cleaned,
            }

    def delete_invite(self, invite_id: str, *, actor_id: str = "local:owner", reason: str = "") -> Dict[str, Any]:
        """Permanently remove an invite entry from `team_hub.json` (audit log preserved)."""
        clean_id = str(invite_id or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            raw = state["invites"].pop(clean_id, None)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "not_found", "error": f"Invite '{clean_id}' not found."}
            self._save_state_locked(state)
            self._append_audit_locked(
                action="invite_deleted",
                actor_id=actor_id,
                details={"invite_id": clean_id, "reason": str(reason or "deleted_by_owner")[:240]},
            )
            return {"ok": True, "status": "deleted", "invite_id": clean_id}

    def purge_inactive(self, *, actor_id: str = "local:owner") -> Dict[str, Any]:
        """Remove all revoked devices/members and all used/revoked/expired invites (Vault scrubbed + audit logged)."""
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            vault = self._open_vault()
            removed_devices: List[str] = []
            removed_members: List[str] = []
            removed_invites: List[str] = []

            for dev_id, raw_d in list(state["devices"].items()):
                if not isinstance(raw_d, dict):
                    continue
                dev = TeamDeviceRecord.from_dict(raw_d)
                if not dev.revoked:
                    continue
                state["devices"].pop(dev_id, None)
                removed_devices.append(dev_id)
                if dev.token_key_id:
                    try:
                        vault.delete_secret("mcp_tokens", dev.token_key_id, actor=actor_id)
                    except Exception:
                        pass

            active_member_ids = {
                str(d.get("member_id") or "")
                for d in state["devices"].values()
                if isinstance(d, dict) and d.get("member_id")
            }
            for mem_id, raw_m in list(state["members"].items()):
                if not isinstance(raw_m, dict):
                    continue
                mem = TeamMemberRecord.from_dict(raw_m)
                if mem.revoked or mem_id not in active_member_ids:
                    state["members"].pop(mem_id, None)
                    removed_members.append(mem_id)

            for inv_id, raw_i in list(state["invites"].items()):
                if not isinstance(raw_i, dict):
                    continue
                inv = TeamInviteRecord.from_dict(raw_i)
                if inv.used or inv.revoked or inv.is_expired():
                    state["invites"].pop(inv_id, None)
                    removed_invites.append(inv_id)

            if removed_devices or removed_members or removed_invites:
                self._save_state_locked(state)
                self._append_audit_locked(
                    action="inactive_records_purged",
                    actor_id=actor_id,
                    details={
                        "removed_devices": removed_devices,
                        "removed_members": removed_members,
                        "removed_invites": removed_invites,
                    },
                )
            return {
                "ok": True,
                "removed_devices": len(removed_devices),
                "removed_members": len(removed_members),
                "removed_invites": len(removed_invites),
            }

    # ------------------------------------------------------------------
    # Presence Heartbeat & Inventory
    # ------------------------------------------------------------------
    def _compute_presence_state(self, dev: TeamDeviceRecord, now: datetime) -> str:
        if dev.revoked:
            return "revoked"
        seen = parse_iso_utc(dev.last_seen_utc)
        if seen is None:
            return PRESENCE_DISCONNECTED
        age_s = max(0.0, (now - seen).total_seconds())
        if age_s <= self.config.presence_idle_seconds:
            return PRESENCE_CONNECTED
        if age_s <= self.config.presence_offline_seconds:
            return PRESENCE_IDLE
        return PRESENCE_DISCONNECTED

    def record_heartbeat(
        self,
        *,
        actor_id: str,
        device_id: str = "",
        workspace_alias: str = "",
        active_phase_id: Optional[int] = None,
        status_note: str = "",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        """Record an authenticated presence heartbeat for a paired device."""
        clean_actor = str(actor_id or "").strip().lower()
        clean_dev = str(device_id or "").strip()
        with self._lock, shared_interprocess_lock(self.lock_path):
            state = self._load_state_locked()
            target_dev_id: Optional[str] = None
            if clean_dev and clean_dev in state["devices"]:
                raw_d = state["devices"][clean_dev]
                if isinstance(raw_d, dict) and str(raw_d.get("actor_id") or "").lower() == clean_actor:
                    target_dev_id = clean_dev
            if target_dev_id is None:
                for did, raw_d in state["devices"].items():
                    if isinstance(raw_d, dict) and str(raw_d.get("actor_id") or "").lower() == clean_actor and not raw_d.get("revoked"):
                        target_dev_id = did
                        break

            if target_dev_id is None:
                # Non-paired local/admin actor heartbeat — return ok without polluting device table
                return {
                    "ok": True,
                    "status": PRESENCE_CONNECTED,
                    "actor_id": clean_actor,
                    "timestamp_utc": utc_now_iso(),
                }

            dev = TeamDeviceRecord.from_dict(state["devices"][target_dev_id])
            if dev.revoked:
                return {"ok": False, "status": "revoked", "error": "Device has been revoked."}
            dev.last_seen_utc = utc_now_iso()
            if workspace_alias:
                dev.last_workspace = str(workspace_alias).strip()[:64]
            if active_phase_id is not None:
                dev.last_phase_id = int(active_phase_id)
            if status_note:
                dev.status_note = str(status_note).strip()[:160]
            if client_ip:
                dev.client_ip = str(client_ip).strip()[:64]
            state["devices"][target_dev_id] = dev.to_dict()
            self._save_state_locked(state)
            return {
                "ok": True,
                "status": PRESENCE_CONNECTED,
                "device_id": dev.device_id,
                "member_id": dev.member_id,
                "actor_id": dev.actor_id,
                "last_seen_utc": dev.last_seen_utc,
            }

    def list_presence(self, *, now_utc: Optional[datetime] = None) -> List[Dict[str, Any]]:
        now = now_utc or utc_now()
        with self._lock:
            state = self._load_state_locked()
            members = state.get("members") or {}
            out: List[Dict[str, Any]] = []
            for dev_id in sorted((state.get("devices") or {}).keys()):
                raw_d = state["devices"][dev_id]
                if not isinstance(raw_d, dict):
                    continue
                dev = TeamDeviceRecord.from_dict(raw_d)
                mem = members.get(dev.member_id) if isinstance(members.get(dev.member_id), dict) else {}
                out.append(
                    {
                        "device_id": dev.device_id,
                        "member_id": dev.member_id,
                        "display_name": str(mem.get("display_name") or dev.member_id),
                        "device_name": dev.device_name,
                        "actor_id": dev.actor_id,
                        "role": str(mem.get("role") or MCP_ROLE_OBSERVER),
                        "llm_egress_policy": str(mem.get("llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY),
                        "allowed_workspaces": list(mem.get("allowed_workspaces") or []),
                        "presence": self._compute_presence_state(dev, now),
                        "last_seen_utc": dev.last_seen_utc,
                        "last_workspace": dev.last_workspace,
                        "last_phase_id": dev.last_phase_id,
                        "status_note": dev.status_note,
                        "token_fingerprint": dev.token_fingerprint,
                        "revoked": dev.revoked,
                    }
                )
            return out

    def get_snapshot(self, *, cert_sha256: str = "", host_mode: bool = False) -> Dict[str, Any]:
        with self._lock:
            state = self._load_state_locked()
            members = [
                TeamMemberRecord.from_dict(v).to_dict()
                for _, v in sorted((state.get("members") or {}).items())
                if isinstance(v, dict)
            ]
            invites = [
                TeamInviteRecord.from_dict(v).to_safe_dict()
                for _, v in sorted((state.get("invites") or {}).items())
                if isinstance(v, dict)
            ]
            presence = self.list_presence()
            return {
                "ok": True,
                "schema_version": TEAM_HUB_SCHEMA_VERSION,
                "phase": "C1_OBSERVER_HUB",
                "team_host_mode": bool(host_mode or self.config.team_host_mode),
                "cert_sha256": str(cert_sha256 or ""),
                "config": self.config.to_safe_dict(),
                "counts": {
                    "members_active": sum(1 for m in members if not m.get("revoked")),
                    "devices_connected": sum(1 for p in presence if p["presence"] == PRESENCE_CONNECTED),
                    "devices_idle": sum(1 for p in presence if p["presence"] == PRESENCE_IDLE),
                    "devices_total": len(presence),
                    "invites_active": sum(1 for i in invites if not i["used"] and not i["revoked"] and not i["expired"]),
                },
                "members": members,
                "devices": presence,
                "invites": invites,
            }


def pair_with_team_host(
    invite_uri: str,
    *,
    device_name: str = "LAPO Desktop Client",
    display_name: str = "",
    credential_vault_path: Optional[str | Path] = None,
    timeout_s: float = 12.0,
    require_tls13: bool = True,
) -> Dict[str, Any]:
    """
    Client-side Phase C1 pairing flow (ADR §2.5):
    1. Parse & validate `lapo-invite://v1?data=...` URI.
    2. Establish TLS 1.3 connection and verify peer DER SHA-256 fingerprint against `cert_sha256`
       STRICTLY BEFORE transmitting the pairing token.
    3. Redeem single-use pairing token at `POST /api/v1/team/pair`.
    4. Store the returned dedicated `device_token` securely inside the client's local
       encrypted `CredentialStore` (never plaintext on disk).
    """
    inv = decode_invite_code(invite_uri)
    if inv["scheme"] != "https":
        raise ValueError("Direct TeamHub pairing requires HTTPS with certificate pinning (`scheme='https'`).")

    client = PinnedTlsHttpClient(
        inv["host"],
        inv["port"],
        inv["cert_sha256"],
        timeout_s=timeout_s,
        require_tls13=require_tls13,
    )
    status_code, resp, tls_ver = client.request_json(
        "POST",
        "/api/v1/team/pair",
        body={
            "invite_id": inv["invite_id"],
            "pairing_token": inv["pairing_token"],
            "device_name": str(device_name or "LAPO Desktop Client").strip()[:80],
            "display_name": str(display_name or "").strip()[:80],
        },
    )
    if status_code != 200 or not resp.get("ok"):
        return {
            "ok": False,
            "status_code": status_code,
            "status": str(resp.get("status") or "pairing_failed"),
            "error": str(resp.get("error") or f"Host rejected pairing (HTTP {status_code})."),
        }

    device_token = str(resp.get("device_token") or "").strip()
    device_id = str(resp.get("device_id") or "").strip()
    if not device_token or not device_id:
        return {"ok": False, "status": "invalid_host_response", "error": "Host did not issue a valid device_token."}

    vault = CredentialStore(credential_vault_path or get_default_credential_vault_path())
    vault_key = f"team_client_{device_id}"
    cred_rec = vault.set_secret(
        "mcp_tokens",
        vault_key,
        device_token,
        metadata={
            "actor_id": str(resp.get("actor_id") or f"observer:{device_id}"),
            "role": str(resp.get("role") or MCP_ROLE_OBSERVER),
            "host": inv["host"],
            "port": inv["port"],
            "mcp_path": str(inv.get("mcp_path") or "/mcp"),
            "cert_sha256": inv["cert_sha256"],
            "member_id": str(resp.get("member_id") or ""),
            "device_id": device_id,
            "allowed_workspaces": list(resp.get("allowed_workspaces") or inv.get("allowed_workspaces") or []),
            "llm_egress_policy": str(resp.get("llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY),
            "enabled": True,
        },
        actor="team_client_pair",
    )

    return {
        "ok": True,
        "status": "paired",
        "tls_version": tls_ver,
        "host": inv["host"],
        "port": inv["port"],
        "mcp_path": str(inv.get("mcp_path") or "/mcp"),
        "cert_sha256": inv["cert_sha256"],
        "member_id": str(resp.get("member_id") or ""),
        "device_id": device_id,
        "actor_id": str(resp.get("actor_id") or ""),
        "role": str(resp.get("role") or MCP_ROLE_OBSERVER),
        "allowed_workspaces": list(resp.get("allowed_workspaces") or []),
        "llm_egress_policy": str(resp.get("llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY),
        "vault_key_id": vault_key,
        "token_fingerprint": cred_rec.fingerprint,
    }
