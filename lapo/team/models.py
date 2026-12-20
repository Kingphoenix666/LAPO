"""
Typed data models & constants for LAPO TeamHub (Phase C1 — Observer Hub, TLS Pinning,
Single-Use Invite Pairing, Member/Device Registry, Presence Heartbeat, and LLM Egress Policy).

Zero third-party dependencies (importable in Python >= 3.10 main env and `.venv_mcp`).
"""

from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

TEAM_HUB_SCHEMA_VERSION = "1.0"
TEAM_INVITE_SCHEME = "lapo-invite"
TEAM_INVITE_VERSION = 1

# Phase C1 supports Observer remote mode (zero Remote Write) alongside local Owner/Admin management
SUPPORTED_TEAM_ROLES: Tuple[str, ...] = (
    "observer",
    "reviewer",
    "admin",
    "owner",
)

# Remote roles permitted for invite redemption in Phase C1 (Observer-only invariant)
PHASE_C1_REMOTE_ROLES: Tuple[str, ...] = ("observer",)

# LLM data egress policies (ADR §2.1)
LLM_EGRESS_LOCAL_ONLY = "local_only"
LLM_EGRESS_LAN_PRIVATE = "lan_private"
LLM_EGRESS_ANY = "any"
SUPPORTED_LLM_EGRESS_POLICIES: Tuple[str, ...] = (
    LLM_EGRESS_LOCAL_ONLY,
    LLM_EGRESS_LAN_PRIVATE,
    LLM_EGRESS_ANY,
)

# Presence states
PRESENCE_CONNECTED = "connected"
PRESENCE_IDLE = "idle"
PRESENCE_DISCONNECTED = "disconnected"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not str(raw).strip():
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_llm_egress_policy(policy: str) -> str:
    val = str(policy or LLM_EGRESS_LOCAL_ONLY).strip().lower()
    if val not in SUPPORTED_LLM_EGRESS_POLICIES:
        raise ValueError(
            f"Unsupported llm_egress_policy {policy!r}. Allowed: {', '.join(SUPPORTED_LLM_EGRESS_POLICIES)}."
        )
    return val


@dataclass(frozen=True)
class TlsCertificateInfo:
    """Metadata describing an active TLS certificate (never includes private key material)."""

    cert_path: str
    key_path: str
    sha256_fingerprint: str
    backend: str
    hostnames: Tuple[str, ...] = ()
    ip_addresses: Tuple[str, ...] = ()
    created_utc: str = ""

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "cert_path": self.cert_path,
            "sha256_fingerprint": self.sha256_fingerprint,
            "backend": self.backend,
            "hostnames": list(self.hostnames),
            "ip_addresses": list(self.ip_addresses),
            "created_utc": self.created_utc,
        }


@dataclass
class TeamConfig:
    """Non-secret persistent configuration for LAPO TeamHub (Phase C1)."""

    team_host_mode: bool = False
    auto_tls: bool = True
    behind_tls_proxy: bool = False
    trusted_proxy_ips: List[str] = field(default_factory=list)
    default_llm_egress_policy: str = LLM_EGRESS_LOCAL_ONLY
    invite_ttl_seconds: int = 900
    presence_idle_seconds: int = 120
    presence_offline_seconds: int = 300

    def __post_init__(self) -> None:
        self.team_host_mode = bool(self.team_host_mode)
        self.auto_tls = bool(self.auto_tls)
        self.behind_tls_proxy = bool(self.behind_tls_proxy)
        self.trusted_proxy_ips = [str(x).strip() for x in (self.trusted_proxy_ips or []) if str(x).strip()]
        self.default_llm_egress_policy = validate_llm_egress_policy(self.default_llm_egress_policy)
        self.invite_ttl_seconds = max(60, min(int(self.invite_ttl_seconds or 900), 86400))
        self.presence_idle_seconds = max(15, min(int(self.presence_idle_seconds or 120), 3600))
        self.presence_offline_seconds = max(
            self.presence_idle_seconds + 15,
            min(int(self.presence_offline_seconds or 300), 7200),
        )

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "team_host_mode": self.team_host_mode,
            "auto_tls": self.auto_tls,
            "behind_tls_proxy": self.behind_tls_proxy,
            "trusted_proxy_ips": list(self.trusted_proxy_ips),
            "default_llm_egress_policy": self.default_llm_egress_policy,
            "invite_ttl_seconds": self.invite_ttl_seconds,
            "presence_idle_seconds": self.presence_idle_seconds,
            "presence_offline_seconds": self.presence_offline_seconds,
        }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "TeamConfig":
        if not isinstance(data, dict):
            return cls()
        return cls(
            team_host_mode=bool(data.get("team_host_mode", False)),
            auto_tls=bool(data.get("auto_tls", True)),
            behind_tls_proxy=bool(data.get("behind_tls_proxy", False)),
            trusted_proxy_ips=list(data.get("trusted_proxy_ips") or []),
            default_llm_egress_policy=str(data.get("default_llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY),
            invite_ttl_seconds=int(data.get("invite_ttl_seconds", 900)),
            presence_idle_seconds=int(data.get("presence_idle_seconds", 120)),
            presence_offline_seconds=int(data.get("presence_offline_seconds", 300)),
        )


@dataclass
class TeamMemberRecord:
    member_id: str
    display_name: str
    role: str = "observer"
    allowed_workspaces: List[str] = field(default_factory=list)
    llm_egress_policy: str = LLM_EGRESS_LOCAL_ONLY
    enabled: bool = True
    revoked: bool = False
    created_utc: str = field(default_factory=utc_now_iso)
    revoked_utc: Optional[str] = None
    revoke_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TeamMemberRecord":
        return cls(
            member_id=str(raw.get("member_id") or ""),
            display_name=str(raw.get("display_name") or raw.get("member_id") or ""),
            role=str(raw.get("role") or "observer").strip().lower(),
            allowed_workspaces=[str(x) for x in (raw.get("allowed_workspaces") or []) if str(x)],
            llm_egress_policy=validate_llm_egress_policy(str(raw.get("llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY)),
            enabled=bool(raw.get("enabled", True)),
            revoked=bool(raw.get("revoked", False)),
            created_utc=str(raw.get("created_utc") or utc_now_iso()),
            revoked_utc=str(raw["revoked_utc"]) if raw.get("revoked_utc") else None,
            revoke_reason=str(raw.get("revoke_reason") or ""),
        )


@dataclass
class TeamDeviceRecord:
    device_id: str
    member_id: str
    device_name: str
    actor_id: str
    token_key_id: str
    token_fingerprint: str = ""
    cert_fingerprint: str = ""
    issued_utc: str = field(default_factory=utc_now_iso)
    last_seen_utc: str = field(default_factory=utc_now_iso)
    last_workspace: str = ""
    last_phase_id: Optional[int] = None
    status_note: str = ""
    client_ip: str = ""
    revoked: bool = False
    revoked_utc: Optional[str] = None
    revoke_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TeamDeviceRecord":
        return cls(
            device_id=str(raw.get("device_id") or ""),
            member_id=str(raw.get("member_id") or ""),
            device_name=str(raw.get("device_name") or "Unknown Device"),
            actor_id=str(raw.get("actor_id") or ""),
            token_key_id=str(raw.get("token_key_id") or ""),
            token_fingerprint=str(raw.get("token_fingerprint") or ""),
            cert_fingerprint=str(raw.get("cert_fingerprint") or ""),
            issued_utc=str(raw.get("issued_utc") or utc_now_iso()),
            last_seen_utc=str(raw.get("last_seen_utc") or utc_now_iso()),
            last_workspace=str(raw.get("last_workspace") or ""),
            last_phase_id=int(raw["last_phase_id"]) if raw.get("last_phase_id") is not None else None,
            status_note=str(raw.get("status_note") or ""),
            client_ip=str(raw.get("client_ip") or ""),
            revoked=bool(raw.get("revoked", False)),
            revoked_utc=str(raw["revoked_utc"]) if raw.get("revoked_utc") else None,
            revoke_reason=str(raw.get("revoke_reason") or ""),
        )


@dataclass
class TeamInviteRecord:
    """Stored invite metadata — NEVER holds the plaintext pairing_token (only SHA-256 hash)."""

    invite_id: str
    token_hash: str
    role: str = "observer"
    display_name_hint: str = ""
    allowed_workspaces: List[str] = field(default_factory=list)
    llm_egress_policy: str = LLM_EGRESS_LOCAL_ONLY
    created_by: str = "local:owner"
    created_utc: str = field(default_factory=utc_now_iso)
    expires_utc: str = ""
    used: bool = False
    used_utc: Optional[str] = None
    used_by_member_id: Optional[str] = None
    used_by_device_id: Optional[str] = None
    revoked: bool = False
    revoked_utc: Optional[str] = None

    def is_expired(self, now_utc: Optional[datetime] = None) -> bool:
        exp = parse_iso_utc(self.expires_utc)
        if exp is None:
            return True
        return (now_utc or utc_now()) >= exp

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "invite_id": self.invite_id,
            "role": self.role,
            "display_name_hint": self.display_name_hint,
            "allowed_workspaces": list(self.allowed_workspaces),
            "llm_egress_policy": self.llm_egress_policy,
            "created_by": self.created_by,
            "created_utc": self.created_utc,
            "expires_utc": self.expires_utc,
            "used": self.used,
            "used_utc": self.used_utc,
            "used_by_member_id": self.used_by_member_id,
            "used_by_device_id": self.used_by_device_id,
            "revoked": self.revoked,
            "revoked_utc": self.revoked_utc,
            "expired": self.is_expired(),
        }

    def to_storage_dict(self) -> Dict[str, Any]:
        d = self.to_safe_dict()
        d.pop("expired", None)
        d["token_hash"] = self.token_hash
        return d

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TeamInviteRecord":
        return cls(
            invite_id=str(raw.get("invite_id") or ""),
            token_hash=str(raw.get("token_hash") or ""),
            role=str(raw.get("role") or "observer").strip().lower(),
            display_name_hint=str(raw.get("display_name_hint") or ""),
            allowed_workspaces=[str(x) for x in (raw.get("allowed_workspaces") or []) if str(x)],
            llm_egress_policy=validate_llm_egress_policy(str(raw.get("llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY)),
            created_by=str(raw.get("created_by") or "local:owner"),
            created_utc=str(raw.get("created_utc") or utc_now_iso()),
            expires_utc=str(raw.get("expires_utc") or ""),
            used=bool(raw.get("used", False)),
            used_utc=str(raw["used_utc"]) if raw.get("used_utc") else None,
            used_by_member_id=str(raw["used_by_member_id"]) if raw.get("used_by_member_id") else None,
            used_by_device_id=str(raw["used_by_device_id"]) if raw.get("used_by_device_id") else None,
            revoked=bool(raw.get("revoked", False)),
            revoked_utc=str(raw["revoked_utc"]) if raw.get("revoked_utc") else None,
        )


def encode_invite_code(payload: Dict[str, Any]) -> str:
    """Encode a canonical single-use invite payload into a shareable `lapo-invite://v1?data=...` URI."""
    raw_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw_json).decode("ascii").rstrip("=")
    return f"{TEAM_INVITE_SCHEME}://v{TEAM_INVITE_VERSION}?data={b64}"


def decode_invite_code(invite_uri: str) -> Dict[str, Any]:
    """Parse and validate a `lapo-invite://v1?data=...` URI (strict schema validation)."""
    text = str(invite_uri or "").strip()
    if not text:
        raise ValueError("Invite code must not be empty.")
    parsed = urlparse(text)
    if parsed.scheme.lower() != TEAM_INVITE_SCHEME:
        raise ValueError(f"Invalid invite URI scheme {parsed.scheme!r}; expected '{TEAM_INVITE_SCHEME}://'.")
    qs = parse_qs(parsed.query)
    raw_b64 = (qs.get("data") or [""])[0].strip()
    if not raw_b64:
        raise ValueError("Invite URI is missing the 'data' payload parameter.")
    pad = "=" * ((4 - (len(raw_b64) % 4)) % 4)
    try:
        decoded = base64.urlsafe_b64decode((raw_b64 + pad).encode("ascii"))
        obj = json.loads(decoded.decode("utf-8"))
    except Exception as err:
        raise ValueError(f"Malformed invite code payload: {err}") from err
    if not isinstance(obj, dict):
        raise ValueError("Invite payload must decode to a JSON object.")
    for req in ("host", "port", "invite_id", "pairing_token"):
        if not obj.get(req):
            raise ValueError(f"Invite payload missing required field '{req}'.")
    scheme = str(obj.get("scheme") or "https").strip().lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"Unsupported invite transport scheme '{scheme}'.")
    cert_pin = str(obj.get("cert_sha256") or "").strip().lower().replace(":", "")
    if scheme == "https" and len(cert_pin) != 64:
        raise ValueError("HTTPS invite code MUST include a valid 64-hex-char SHA-256 certificate pin (`cert_sha256`).")
    obj["scheme"] = scheme
    obj["cert_sha256"] = cert_pin
    obj["port"] = int(obj["port"])
    return obj
