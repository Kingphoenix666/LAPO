"""
Multi-Identity & Observer Session Registry for LAPO MCP Server (Contract v1.0).

Security invariants:
- Server-side authorization ONLY: a client's tool arguments can NEVER alter its role,
  actor_id, permissions, or workspace scope.
- Constant-time token digest verification (`hmac.compare_digest`).
- Request-scoped principal binding via Python `contextvars` for safe concurrency across
  multiple simultaneous Streamable HTTP observer sessions (e.g. `observer:gpt` + `observer:gemini`).
- Zero third-party dependencies (importable in Python >= 3.10 and `.venv_mcp`).
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from lapo.mcp.policies import normalize_identifier

# Canonical MCP roles
MCP_ROLE_OBSERVER = "observer"
MCP_ROLE_EXECUTOR = "executor"
MCP_ROLE_ADMIN = "admin"
MCP_ROLE_EXTERNAL_CLIENT = "external_mcp_client"

SUPPORTED_MCP_ROLES: Tuple[str, ...] = (
    MCP_ROLE_OBSERVER,
    MCP_ROLE_EXECUTOR,
    MCP_ROLE_ADMIN,
    MCP_ROLE_EXTERNAL_CLIENT,
)

# Fine-grained semantic permissions (Proposal Section 8.3)
DEFAULT_OBSERVER_PERMISSIONS: Tuple[str, ...] = (
    "observe_project",
    "read_source",
    "read_verification",
    "discuss_findings",
    "submit_finding",
    "suggest_live_request",
)

DEFAULT_EXECUTOR_PERMISSIONS: Tuple[str, ...] = (
    "observe_project",
    "read_source",
    "read_verification",
    "run_checks",
    "write_workspace",
)

DEFAULT_ADMIN_PERMISSIONS: Tuple[str, ...] = (
    "observe_project",
    "read_source",
    "read_verification",
    "read_terminal_summary",
    "read_snapshots",
    "run_checks",
    "discuss_findings",
    "submit_finding",
    "suggest_live_request",
    "issue_live_request",
    "manage_review_decisions",
    "control_execution",
    "manage_workspaces",
    "manage_runtime_settings",
    "write_workspace",
)

DEFAULT_EXTERNAL_CLIENT_PERMISSIONS: Tuple[str, ...] = (
    "observe_project",
    "read_source",
    "read_verification",
)

# Canonical built-in identity templates
BUILTIN_IDENTITY_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "observer:gpt": {
        "actor_id": "observer:gpt",
        "role": MCP_ROLE_OBSERVER,
        "display_name": "GPT Observer",
        "provider_hint": "openai",
        "permissions": DEFAULT_OBSERVER_PERMISSIONS,
    },
    "observer:gemini": {
        "actor_id": "observer:gemini",
        "role": MCP_ROLE_OBSERVER,
        "display_name": "Gemini Observer",
        "provider_hint": "google",
        "permissions": DEFAULT_OBSERVER_PERMISSIONS,
    },
    "executor:local": {
        "actor_id": "executor:local",
        "role": MCP_ROLE_EXECUTOR,
        "display_name": "Local Executor",
        "provider_hint": "local",
        "permissions": DEFAULT_EXECUTOR_PERMISSIONS,
    },
    "admin": {
        "actor_id": "admin",
        "role": MCP_ROLE_ADMIN,
        "display_name": "LAPO Admin",
        "provider_hint": "operator",
        "permissions": DEFAULT_ADMIN_PERMISSIONS,
    },
    "external_mcp_client": {
        "actor_id": "external_mcp_client",
        "role": MCP_ROLE_EXTERNAL_CLIENT,
        "display_name": "External MCP Client",
        "provider_hint": "generic",
        "permissions": DEFAULT_EXTERNAL_CLIENT_PERMISSIONS,
    },
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not str(raw).strip():
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def validate_mcp_role(role: str) -> str:
    r = str(role or "").strip().lower()
    if r not in SUPPORTED_MCP_ROLES:
        raise ValueError(f"Unsupported MCP role {role!r}. Allowed: {', '.join(SUPPORTED_MCP_ROLES)}.")
    return r


def normalize_actor_id(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        raise ValueError("actor_id must not be empty.")
    if ":" in text:
        prefix, suffix = text.split(":", 1)
        p = normalize_identifier(prefix, fallback="actor", max_len=24).lower()
        s = normalize_identifier(suffix, fallback="default", max_len=48).lower()
        return f"{p}:{s}"
    return normalize_identifier(text, fallback="actor", max_len=64).lower()


def _default_permissions_for_role(role: str) -> Tuple[str, ...]:
    if role == MCP_ROLE_OBSERVER:
        return DEFAULT_OBSERVER_PERMISSIONS
    if role == MCP_ROLE_EXECUTOR:
        return DEFAULT_EXECUTOR_PERMISSIONS
    if role == MCP_ROLE_ADMIN:
        return DEFAULT_ADMIN_PERMISSIONS
    return DEFAULT_EXTERNAL_CLIENT_PERMISSIONS


@dataclass(frozen=True)
class McpPrincipal:
    """
    Immutable authenticated identity bound server-side to an MCP session or HTTP request.

    Never constructed from untrusted client tool parameters.
    """

    actor_id: str
    role: str
    session_id: str = ""
    display_name: str = ""
    provider_hint: str = ""
    allowed_workspaces: Tuple[str, ...] = ()
    permissions: Optional[Tuple[str, ...]] = None
    enabled: bool = True
    revoked: bool = False
    expires_utc: Optional[str] = None
    is_legacy_token: bool = False

    def __post_init__(self) -> None:
        norm_role = validate_mcp_role(self.role)
        norm_actor = normalize_actor_id(self.actor_id)
        object.__setattr__(self, "role", norm_role)
        object.__setattr__(self, "actor_id", norm_actor)
        if not self.session_id:
            object.__setattr__(self, "session_id", f"sess-{secrets.token_hex(8)}")
        if not self.display_name:
            object.__setattr__(self, "display_name", norm_actor)
        norm_ws = tuple(
            dict.fromkeys(
                normalize_identifier(w, fallback="").lower()
                for w in (self.allowed_workspaces or ())
                if str(w or "").strip()
            )
        )
        object.__setattr__(self, "allowed_workspaces", norm_ws)
        # Explicit empty permissions=() must fail closed (zero permissions);
        # only omitted permissions=None inherits role defaults.
        raw_perms = _default_permissions_for_role(norm_role) if self.permissions is None else self.permissions
        # Hard invariant: observers NEVER hold write/check/control/terminal/phase/security-mutation permissions.
        if norm_role == MCP_ROLE_OBSERVER:
            forbidden = {
                "write_workspace",
                "run_checks",
                "run_terminal",
                "change_phase",
                "change_security_policy",
                "control_execution",
                "manage_review_decisions",
                "issue_live_request",
            }
            raw_perms = tuple(p for p in raw_perms if str(p) not in forbidden)
        object.__setattr__(self, "permissions", tuple(dict.fromkeys(str(p) for p in raw_perms if str(p).strip())))

    def is_observer(self) -> bool:
        return self.role == MCP_ROLE_OBSERVER

    def is_expired(self, now_utc: Optional[datetime] = None) -> bool:
        exp = _parse_iso_utc(self.expires_utc)
        if exp is None:
            return False
        ref = now_utc or _utc_now()
        return ref >= exp

    def is_active(self, now_utc: Optional[datetime] = None) -> bool:
        return bool(self.enabled) and not bool(self.revoked) and not self.is_expired(now_utc=now_utc)

    def can_access_workspace(self, workspace_alias: str) -> bool:
        if not self.allowed_workspaces:
            return True
        norm = normalize_identifier(workspace_alias, fallback="").lower()
        return norm in self.allowed_workspaces

    def has_permission(self, permission: str) -> bool:
        return str(permission or "").strip() in self.permissions

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "actor_id": self.actor_id,
            "role": self.role,
            "session_id": self.session_id,
            "display_name": self.display_name,
            "provider_hint": self.provider_hint,
            "allowed_workspaces": list(self.allowed_workspaces),
            "permissions": list(self.permissions),
            "enabled": self.enabled,
            "revoked": self.revoked,
            "expires_utc": self.expires_utc,
            "is_legacy_token": self.is_legacy_token,
        }


def make_builtin_principal(
    template_id: str,
    *,
    allowed_workspaces: Sequence[str] = (),
    session_id: str = "",
    expires_utc: Optional[str] = None,
    is_legacy_token: bool = False,
) -> McpPrincipal:
    """Create a `McpPrincipal` from a canonical built-in template."""
    key = normalize_actor_id(template_id)
    tpl = BUILTIN_IDENTITY_TEMPLATES.get(key)
    if tpl is None:
        raise ValueError(
            f"Unknown built-in MCP identity template {template_id!r}. "
            f"Available: {', '.join(sorted(BUILTIN_IDENTITY_TEMPLATES.keys()))}."
        )
    return McpPrincipal(
        actor_id=tpl["actor_id"],
        role=tpl["role"],
        session_id=session_id,
        display_name=tpl["display_name"],
        provider_hint=tpl["provider_hint"],
        allowed_workspaces=tuple(allowed_workspaces),
        permissions=tuple(tpl["permissions"]),
        expires_utc=expires_utc,
        is_legacy_token=is_legacy_token,
    )


# Request-scoped ContextVar holding the server-authenticated MCP principal
_CURRENT_MCP_PRINCIPAL: contextvars.ContextVar[Optional[McpPrincipal]] = contextvars.ContextVar(
    "lapo_current_mcp_principal",
    default=None,
)


def get_current_mcp_principal() -> Optional[McpPrincipal]:
    """Return the authenticated `McpPrincipal` bound to the current async task / thread, if any."""
    return _CURRENT_MCP_PRINCIPAL.get()


def set_current_mcp_principal(principal: Optional[McpPrincipal]) -> contextvars.Token:
    """Bind an authenticated `McpPrincipal` for the current execution context."""
    return _CURRENT_MCP_PRINCIPAL.set(principal)


def reset_current_mcp_principal(token: contextvars.Token) -> None:
    """Restore the previous `McpPrincipal` binding."""
    _CURRENT_MCP_PRINCIPAL.reset(token)


@contextlib.contextmanager
def bind_mcp_principal(principal: Optional[McpPrincipal]) -> Iterator[Optional[McpPrincipal]]:
    """Context manager safely binding and restoring the active `McpPrincipal`."""
    tok = set_current_mcp_principal(principal)
    try:
        yield principal
    finally:
        reset_current_mcp_principal(tok)


@dataclass
class _RegisteredIdentityRecord:
    token_digest: str
    principal: McpPrincipal
    registered_utc: str = field(default_factory=_utc_now_iso)
    last_seen_utc: Optional[str] = None
    last_ack_event_seq: int = 0
    auth_count: int = 0


class McpIdentityRegistry:
    """
    Thread-safe server-side registry mapping Bearer tokens -> `McpPrincipal`.

    Also tracks session health and `last_ack_event_seq` for Observer replay (Phase 2/3).
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records_by_session: Dict[str, _RegisteredIdentityRecord] = {}
        self._vault_store: Optional[Any] = None
        self._vault_signature: Optional[Tuple[int, int, int]] = None

    @staticmethod
    def _vault_stat_signature(store: Any) -> Optional[Tuple[int, int, int]]:
        raw_path = getattr(store, "store_path", None)
        if raw_path is None:
            return None
        try:
            st = Path(raw_path).stat()
            return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))
        except OSError:
            return None

    @staticmethod
    def _build_principal_from_vault_record(
        key_id: str,
        metadata: Dict[str, Any],
        *,
        session_id: str,
    ) -> McpPrincipal:
        meta = metadata if isinstance(metadata, dict) else {}
        actor_raw = str(meta.get("actor_id") or key_id).strip()
        norm_actor = normalize_actor_id(actor_raw)
        tpl = BUILTIN_IDENTITY_TEMPLATES.get(norm_actor)

        raw_role = meta.get("role")
        if raw_role is not None and str(raw_role).strip():
            role = validate_mcp_role(str(raw_role))
        elif tpl is not None:
            role = str(tpl["role"])
        elif norm_actor.startswith("observer:"):
            role = MCP_ROLE_OBSERVER
        elif norm_actor.startswith("executor:"):
            role = MCP_ROLE_EXECUTOR
        elif norm_actor == "admin" or norm_actor.startswith("admin:"):
            role = MCP_ROLE_ADMIN
        else:
            role = MCP_ROLE_EXTERNAL_CLIENT

        display_name = str(meta.get("display_name") or (tpl["display_name"] if tpl else ""))
        provider_hint = str(meta.get("provider_hint") or (tpl["provider_hint"] if tpl else ""))
        raw_ws = meta.get("allowed_workspaces")
        allowed_workspaces = tuple(raw_ws) if isinstance(raw_ws, (list, tuple)) else ()
        raw_perms = meta.get("permissions")
        if isinstance(raw_perms, (list, tuple)):
            permissions: Optional[Tuple[str, ...]] = tuple(raw_perms)
        elif tpl is not None and role == tpl["role"]:
            permissions = tuple(tpl["permissions"])
        else:
            permissions = None
        expires_utc = meta.get("expires_utc")
        expires_str = str(expires_utc).strip() if isinstance(expires_utc, str) and expires_utc.strip() else None
        enabled_val = meta.get("enabled", True)
        enabled = bool(enabled_val) if isinstance(enabled_val, bool) else True

        return McpPrincipal(
            actor_id=norm_actor,
            role=role,
            session_id=session_id,
            display_name=display_name,
            provider_hint=provider_hint,
            allowed_workspaces=allowed_workspaces,
            permissions=permissions,
            enabled=enabled,
            expires_utc=expires_str,
        )

    def _reload_vault_if_changed_locked(self, *, force: bool = False) -> bool:
        store = self._vault_store
        if store is None:
            return False
        sig = self._vault_stat_signature(store)
        if not force and sig == self._vault_signature:
            return False
        self._vault_signature = sig
        if sig is None:
            # Vault file missing/removed: fail closed and drop previously loaded vault entries.
            for sid in [k for k in self._records_by_session.keys() if k.startswith("vault:")]:
                self._records_by_session.pop(sid, None)
            return True
        try:
            self.load_all_from_credential_store(store, replace_vault_entries=True)
        except Exception:
            # Fail closed on corrupt/unreadable vault file: never keep stale revoked tokens alive.
            for sid in [k for k in self._records_by_session.keys() if k.startswith("vault:")]:
                self._records_by_session.pop(sid, None)
        return True

    def attach_credential_store(self, store: Any, *, reload_now: bool = True) -> int:
        """Bind a `CredentialStore` for live `mcp_tokens` hot-reload (rotation/revocation)."""
        with self._lock:
            self._vault_store = store
            self._vault_signature = None
            if reload_now:
                self._reload_vault_if_changed_locked(force=True)
                return sum(
                    1
                    for sid, rec in self._records_by_session.items()
                    if sid.startswith("vault:") and rec.principal.is_active()
                )
            return 0

    def reload_from_credential_store(self, *, force: bool = False) -> bool:
        """Reload `mcp_tokens` from the attached `CredentialStore` if its file changed."""
        with self._lock:
            return self._reload_vault_if_changed_locked(force=force)

    def register_principal(self, token: str, principal: McpPrincipal) -> McpPrincipal:
        raw = str(token or "").strip()
        if not raw:
            raise ValueError("Bearer token must not be empty.")
        digest = _hash_token(raw)
        with self._lock:
            self._records_by_session[principal.session_id] = _RegisteredIdentityRecord(
                token_digest=digest,
                principal=principal,
            )
        return principal

    def register_identity(
        self,
        *,
        actor_id: str,
        role: str,
        token: str,
        display_name: str = "",
        provider_hint: str = "",
        allowed_workspaces: Sequence[str] = (),
        permissions: Optional[Sequence[str]] = None,
        expires_utc: Optional[str] = None,
        session_id: str = "",
        is_legacy_token: bool = False,
    ) -> McpPrincipal:
        principal = McpPrincipal(
            actor_id=actor_id,
            role=role,
            session_id=session_id,
            display_name=display_name,
            provider_hint=provider_hint,
            allowed_workspaces=tuple(allowed_workspaces),
            permissions=tuple(permissions) if permissions is not None else None,
            expires_utc=expires_utc,
            is_legacy_token=is_legacy_token,
        )
        return self.register_principal(token, principal)

    def register_builtin(
        self,
        template_id: str,
        token: str,
        *,
        allowed_workspaces: Sequence[str] = (),
        expires_utc: Optional[str] = None,
        is_legacy_token: bool = False,
    ) -> McpPrincipal:
        principal = make_builtin_principal(
            template_id,
            allowed_workspaces=allowed_workspaces,
            expires_utc=expires_utc,
            is_legacy_token=is_legacy_token,
        )
        return self.register_principal(token, principal)

    def register_legacy_tokens(self, tokens: Iterable[str]) -> List[McpPrincipal]:
        created: List[McpPrincipal] = []
        for idx, raw in enumerate(tokens or ()):
            tok = str(raw or "").strip()
            if not tok:
                continue
            p = make_builtin_principal(
                "external_mcp_client",
                session_id=f"legacy-{idx}-{secrets.token_hex(4)}",
                is_legacy_token=True,
            )
            created.append(self.register_principal(tok, p))
        return created

    def authenticate_token(
        self,
        raw_token: str,
        *,
        now_utc: Optional[datetime] = None,
    ) -> Optional[McpPrincipal]:
        """Constant-time Bearer token lookup returning an active `McpPrincipal` or None."""
        cand = str(raw_token or "").strip()
        if not cand:
            return None
        cand_digest = _hash_token(cand)
        matched_record: Optional[_RegisteredIdentityRecord] = None
        with self._lock:
            self._reload_vault_if_changed_locked(force=False)
            # Constant-time scan across all records to avoid timing side-channels.
            for rec in self._records_by_session.values():
                if hmac.compare_digest(cand_digest, rec.token_digest):
                    matched_record = rec
            if matched_record is None:
                return None
            if not matched_record.principal.is_active(now_utc=now_utc):
                return None
            matched_record.last_seen_utc = _utc_now_iso()
            matched_record.auth_count += 1
            return matched_record.principal

    def is_session_active(
        self,
        session_id: str,
        *,
        now_utc: Optional[datetime] = None,
    ) -> bool:
        """Check whether a registered session is still active (hot-reloading vault if changed)."""
        sid = str(session_id or "").strip()
        if not sid:
            return False
        with self._lock:
            self._reload_vault_if_changed_locked(force=False)
            rec = self._records_by_session.get(sid)
            if rec is None:
                return False
            return rec.principal.is_active(now_utc=now_utc)

    def revoke_session(self, session_id: str) -> bool:
        with self._lock:
            rec = self._records_by_session.get(str(session_id or "").strip())
            if rec is None:
                return False
            p = rec.principal
            rec.principal = McpPrincipal(
                actor_id=p.actor_id,
                role=p.role,
                session_id=p.session_id,
                display_name=p.display_name,
                provider_hint=p.provider_hint,
                allowed_workspaces=p.allowed_workspaces,
                permissions=p.permissions,
                enabled=p.enabled,
                revoked=True,
                expires_utc=p.expires_utc,
                is_legacy_token=p.is_legacy_token,
            )
            return True

    def revoke_actor(self, actor_id: str) -> int:
        norm = normalize_actor_id(actor_id)
        count = 0
        with self._lock:
            for sid, rec in list(self._records_by_session.items()):
                if rec.principal.actor_id == norm:
                    self.revoke_session(sid)
                    count += 1
        return count

    def update_ack_cursor(self, actor_id: str, event_seq: int) -> bool:
        norm = normalize_actor_id(actor_id)
        seq = max(0, int(event_seq))
        updated = False
        with self._lock:
            for rec in self._records_by_session.values():
                if rec.principal.actor_id == norm and rec.principal.is_active():
                    if seq > rec.last_ack_event_seq:
                        rec.last_ack_event_seq = seq
                    rec.last_seen_utc = _utc_now_iso()
                    updated = True
        return updated

    def has_active_identities(self) -> bool:
        with self._lock:
            self._reload_vault_if_changed_locked(force=False)
            return any(rec.principal.is_active() for rec in self._records_by_session.values())

    def list_identities(self) -> List[Dict[str, Any]]:
        """Return safe metadata for all registered identities (zero tokens/digests)."""
        with self._lock:
            self._reload_vault_if_changed_locked(force=False)
            items: List[Dict[str, Any]] = []
            for rec in self._records_by_session.values():
                info = rec.principal.to_safe_dict()
                info["active"] = rec.principal.is_active()
                info["registered_utc"] = rec.registered_utc
                info["last_seen_utc"] = rec.last_seen_utc
                info["last_ack_event_seq"] = rec.last_ack_event_seq
                info["auth_count"] = rec.auth_count
                items.append(info)
            return items

    def load_all_from_credential_store(
        self,
        store: Any,
        *,
        replace_vault_entries: bool = False,
    ) -> int:
        """
        Load all active `mcp_tokens` from a `CredentialStore` using each record's safe metadata.

        Strictly reads ONLY the `mcp_tokens` bucket (never `provider_api_keys`), skips revoked or
        malformed entries fail-closed, and preserves session telemetry when a token digest is unchanged.
        """
        records = store.list_records(category="mcp_tokens", include_revoked=False)
        new_vault_records: Dict[str, _RegisteredIdentityRecord] = {}
        for rec_meta in records or ():
            if not isinstance(rec_meta, dict) or rec_meta.get("revoked"):
                continue
            key_id = str(rec_meta.get("key_id") or "").strip()
            if not key_id:
                continue
            token = store.get_secret("mcp_tokens", key_id)
            if not token or not str(token).strip():
                continue
            session_id = f"vault:{key_id}"
            try:
                principal = self._build_principal_from_vault_record(
                    key_id,
                    rec_meta.get("metadata") or {},
                    session_id=session_id,
                )
            except Exception:
                # Fail-closed: skip malformed identity metadata without breaking valid tokens.
                continue
            digest = _hash_token(str(token).strip())
            new_vault_records[session_id] = _RegisteredIdentityRecord(
                token_digest=digest,
                principal=principal,
            )

        with self._lock:
            if replace_vault_entries:
                for sid in [k for k in self._records_by_session.keys() if k.startswith("vault:")]:
                    if sid not in new_vault_records:
                        self._records_by_session.pop(sid, None)
            for sid, fresh in new_vault_records.items():
                prev = self._records_by_session.get(sid)
                if prev is not None and hmac.compare_digest(prev.token_digest, fresh.token_digest):
                    fresh.registered_utc = prev.registered_utc
                    fresh.last_seen_utc = prev.last_seen_utc
                    fresh.last_ack_event_seq = prev.last_ack_event_seq
                    fresh.auth_count = prev.auth_count
                self._records_by_session[sid] = fresh
            return len(new_vault_records)

    def load_from_credential_store(
        self,
        store: Any,
        identity_specs: Sequence[Dict[str, Any]],
    ) -> int:
        """
        Load active `mcp_tokens` from a `CredentialStore` and bind them to server-side roles.

        Each spec dict expects: `key_id`, `actor_id`, `role`, and optional `display_name`,
        `provider_hint`, `allowed_workspaces`, `permissions`, `expires_utc`.
        """
        loaded = 0
        for spec in identity_specs or ():
            key_id = str(spec.get("key_id") or "").strip()
            actor_id = str(spec.get("actor_id") or key_id).strip()
            role = str(spec.get("role") or MCP_ROLE_OBSERVER).strip()
            if not key_id or not actor_id:
                continue
            token = store.get_secret("mcp_tokens", key_id)
            if not token:
                continue
            self.register_identity(
                actor_id=actor_id,
                role=role,
                token=token,
                display_name=str(spec.get("display_name") or ""),
                provider_hint=str(spec.get("provider_hint") or ""),
                allowed_workspaces=list(spec.get("allowed_workspaces") or ()),
                permissions=list(spec.get("permissions") or ()),
                expires_utc=spec.get("expires_utc"),
            )
            loaded += 1
        return loaded


# Proposal-aligned alias (Section 12.2)
ObserverSessionRegistry = McpIdentityRegistry
