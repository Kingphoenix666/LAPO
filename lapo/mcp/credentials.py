"""
Secure out-of-workspace credential storage for LAPO MCP tokens and provider API keys.

Design goals:
- Zero third-party dependencies (importable in Python >= 3.10 main env and `.venv_mcp`).
- Never stores secrets inside a project workspace directory.
- Uses Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` with CRYPTPROTECT_UI_FORBIDDEN)
  on Windows, and strict user-only permissions (`0o700` dir, `0o600` file) on POSIX platforms.
- Enforces strict separation between `mcp_tokens` and `provider_api_keys`.
- Supports secret rotation, permanent revocation (scrubbing ciphertext), safe metadata listing,
  and an append-only audit log that NEVER records plaintext secrets.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CREDENTIAL_CATEGORIES: Tuple[str, ...] = ("mcp_tokens", "provider_api_keys")
_DPAPI_ENTROPY = b"LAPO-CREDENTIAL-VAULT-V1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_lapo_data_dir() -> Path:
    """Resolve LAPO's dedicated user data dir without importing `lapo.config`."""
    override = os.environ.get("LAPO_DATA_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return (Path(local_app) / "LAPO").resolve()
        return (Path.home() / "AppData" / "Local" / "LAPO").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "LAPO").resolve()
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        return (Path(xdg) / "lapo").resolve()
    return (Path.home() / ".local" / "share" / "lapo").resolve()


def get_default_credential_vault_path() -> Path:
    """Canonical out-of-workspace path for LAPO's encrypted credential vault."""
    return _resolve_lapo_data_dir() / "credentials" / "vault.json"


def _fingerprint_secret(secret_value: str) -> str:
    """Return a short non-reversible SHA-256 prefix for audit/display identification."""
    digest = hashlib.sha256(secret_value.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:12]}"


def _validate_category(category: str) -> str:
    cat = str(category or "").strip()
    if cat not in CREDENTIAL_CATEGORIES:
        raise ValueError(
            f"Invalid credential category {category!r}. Allowed: {', '.join(CREDENTIAL_CATEGORIES)}."
        )
    return cat


def _validate_key_id(key_id: str) -> str:
    cleaned = str(key_id or "").strip()
    if not cleaned:
        raise ValueError("Credential key_id must not be empty.")
    if len(cleaned) > 128:
        raise ValueError("Credential key_id exceeds maximum length (128).")
    return cleaned


def _dpapi_protect(plaintext: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI bound to the current Windows user account."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only available on win32.")

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "LAPO Credential",
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"Windows DPAPI CryptProtectData failed (error={ctypes.GetLastError()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    """Decrypt bytes previously encrypted with `_dpapi_protect`."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only available on win32.")

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"Windows DPAPI CryptUnprotectData failed (error={ctypes.GetLastError()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _encrypt_secret_payload(secret_value: str, *, backend: str) -> Tuple[str, str]:
    raw = secret_value.encode("utf-8")
    if backend == "win32_dpapi":
        blob = _dpapi_protect(raw)
        return "win32_dpapi", "dpapi:" + base64.b64encode(blob).decode("ascii")
    if backend == "posix_mode_0600":
        return "posix_mode_0600", "b64:" + base64.b64encode(raw).decode("ascii")
    raise ValueError(f"Unsupported credential encryption backend: {backend!r}")


def _decrypt_secret_payload(encoded_blob: str) -> str:
    text = str(encoded_blob or "").strip()
    if text.startswith("dpapi:"):
        raw = base64.b64decode(text[len("dpapi:") :].encode("ascii"))
        return _dpapi_unprotect(raw).decode("utf-8")
    if text.startswith("b64:"):
        raw = base64.b64decode(text[len("b64:") :].encode("ascii"))
        return raw.decode("utf-8")
    raise ValueError("Unrecognized encrypted credential envelope.")


def _apply_restrictive_permissions(path: Path, *, is_dir: bool = False) -> None:
    if sys.platform == "win32":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def _atomic_write_vault(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(path.parent, is_dir=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(prefix=".lapo_vault_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
        _apply_restrictive_permissions(tmp_path, is_dir=False)
        os.replace(tmp_path, path)
        _apply_restrictive_permissions(path, is_dir=False)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


@dataclass(frozen=True)
class CredentialRecord:
    """Safe metadata view of a stored credential (never holds raw secret)."""

    category: str
    key_id: str
    fingerprint: str
    backend: str
    created_utc: str
    updated_utc: str
    rotated_count: int = 0
    revoked: bool = False
    revoked_utc: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "key_id": self.key_id,
            "fingerprint": self.fingerprint,
            "backend": self.backend,
            "created_utc": self.created_utc,
            "updated_utc": self.updated_utc,
            "rotated_count": self.rotated_count,
            "revoked": self.revoked,
            "revoked_utc": self.revoked_utc,
            "metadata": dict(self.metadata),
        }


class CredentialStore:
    """
    Thread-safe out-of-workspace credential vault supporting Windows DPAPI and POSIX 0600 fallback.

    Strictly separates `mcp_tokens` (observer/executor/client bearer tokens) from
    `provider_api_keys` (upstream OpenAI/Gemini/Anthropic/etc. API keys).
    """

    def __init__(
        self,
        store_path: Optional[str | Path] = None,
        *,
        forbidden_workspace_dirs: Optional[List[str | Path]] = None,
        force_backend: Optional[str] = None,
    ) -> None:
        self._lock = threading.RLock()
        self.store_path: Path = (
            Path(store_path).expanduser().resolve()
            if store_path is not None
            else get_default_credential_vault_path().resolve()
        )
        self.audit_log_path: Path = self.store_path.parent / "credentials_audit.jsonl"

        for ws in forbidden_workspace_dirs or ():
            ws_root = Path(ws).expanduser().resolve()
            try:
                self.store_path.relative_to(ws_root)
                raise ValueError(
                    f"Credential vault path '{self.store_path}' must not reside inside project workspace '{ws_root}'."
                )
            except ValueError as err:
                if "must not reside inside" in str(err):
                    raise

        if force_backend is not None:
            if force_backend not in ("win32_dpapi", "posix_mode_0600"):
                raise ValueError(f"Invalid credential backend: {force_backend!r}")
            self.backend = force_backend
        else:
            self.backend = "win32_dpapi" if sys.platform == "win32" else "posix_mode_0600"

    def _load_raw_locked(self) -> Dict[str, Any]:
        if not self.store_path.is_file():
            return {
                "schema_version": 1,
                "categories": {cat: {} for cat in CREDENTIAL_CATEGORIES},
            }
        try:
            data = json.loads(self.store_path.read_text(encoding="utf-8"))
        except Exception as err:
            raise ValueError(f"Corrupted credential vault at {self.store_path}: {err}") from err
        if not isinstance(data, dict):
            raise ValueError(f"Invalid credential vault structure at {self.store_path}.")
        cats = data.setdefault("categories", {})
        if not isinstance(cats, dict):
            cats = {}
            data["categories"] = cats
        for cat in CREDENTIAL_CATEGORIES:
            if not isinstance(cats.get(cat), dict):
                cats[cat] = {}
        return data

    def _append_audit_locked(
        self,
        *,
        action: str,
        category: str,
        key_id: str,
        actor: str,
        fingerprint: str = "",
        reason: str = "",
    ) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        _apply_restrictive_permissions(self.audit_log_path.parent, is_dir=True)
        entry = {
            "timestamp_utc": _utc_now_iso(),
            "action": str(action),
            "category": category,
            "key_id": key_id,
            "actor": str(actor or "local_admin"),
            "fingerprint": fingerprint,
            "reason": str(reason or ""),
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with open(self.audit_log_path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
        _apply_restrictive_permissions(self.audit_log_path, is_dir=False)

    @staticmethod
    def _record_from_entry(category: str, key_id: str, entry: Dict[str, Any]) -> CredentialRecord:
        return CredentialRecord(
            category=category,
            key_id=key_id,
            fingerprint=str(entry.get("fingerprint") or ""),
            backend=str(entry.get("backend") or ""),
            created_utc=str(entry.get("created_utc") or ""),
            updated_utc=str(entry.get("updated_utc") or ""),
            rotated_count=int(entry.get("rotated_count") or 0),
            revoked=bool(entry.get("revoked", False)),
            revoked_utc=entry.get("revoked_utc"),
            metadata=dict(entry.get("metadata") or {}),
        )

    def set_secret(
        self,
        category: str,
        key_id: str,
        secret_value: str,
        *,
        metadata: Optional[Dict[str, Any]] = None,
        actor: str = "local_admin",
    ) -> CredentialRecord:
        """Create or replace a secret inside the specified category."""
        cat = _validate_category(category)
        kid = _validate_key_id(key_id)
        val = str(secret_value or "").strip()
        if not val:
            raise ValueError("Secret value must not be empty.")

        with self._lock:
            vault = self._load_raw_locked()
            bucket = vault["categories"][cat]
            prev = bucket.get(kid) if isinstance(bucket.get(kid), dict) else None
            now = _utc_now_iso()
            used_backend, blob = _encrypt_secret_payload(val, backend=self.backend)
            fp = _fingerprint_secret(val)
            safe_meta = _sanitize_metadata(metadata)
            entry = {
                "fingerprint": fp,
                "backend": used_backend,
                "ciphertext": blob,
                "created_utc": prev.get("created_utc", now) if prev else now,
                "updated_utc": now,
                "rotated_count": int(prev.get("rotated_count", 0)) if prev else 0,
                "revoked": False,
                "revoked_utc": None,
                "metadata": safe_meta,
            }
            bucket[kid] = entry
            _atomic_write_vault(self.store_path, vault)
            self._append_audit_locked(
                action="set",
                category=cat,
                key_id=kid,
                actor=actor,
                fingerprint=fp,
            )
            return self._record_from_entry(cat, kid, entry)

    def get_secret(
        self,
        category: str,
        key_id: str,
    ) -> Optional[str]:
        """Decrypt and return an active (non-revoked) secret, or None if missing/revoked."""
        cat = _validate_category(category)
        kid = _validate_key_id(key_id)
        with self._lock:
            vault = self._load_raw_locked()
            entry = vault["categories"][cat].get(kid)
            if not isinstance(entry, dict):
                return None
            if entry.get("revoked"):
                return None
            blob = entry.get("ciphertext")
            if not blob:
                return None
            return _decrypt_secret_payload(str(blob))

    def verify_secret(self, category: str, key_id: str, candidate: str) -> bool:
        """Constant-time verification against an active stored secret."""
        cand = str(candidate or "").strip()
        if not cand:
            return False
        stored = self.get_secret(category, key_id)
        if stored is None:
            return False
        return hmac.compare_digest(cand, stored)

    def rotate_secret(
        self,
        category: str,
        key_id: str,
        new_secret_value: Optional[str] = None,
        *,
        actor: str = "local_admin",
    ) -> Tuple[str, CredentialRecord]:
        """Rotate an existing or new secret; generates a 256-bit URL-safe token if omitted."""
        cat = _validate_category(category)
        kid = _validate_key_id(key_id)
        val = (
            str(new_secret_value).strip()
            if new_secret_value is not None
            else secrets.token_urlsafe(32)
        )
        if not val:
            raise ValueError("Rotated secret value must not be empty.")

        with self._lock:
            vault = self._load_raw_locked()
            bucket = vault["categories"][cat]
            prev = bucket.get(kid) if isinstance(bucket.get(kid), dict) else None
            now = _utc_now_iso()
            used_backend, blob = _encrypt_secret_payload(val, backend=self.backend)
            fp = _fingerprint_secret(val)
            entry = {
                "fingerprint": fp,
                "backend": used_backend,
                "ciphertext": blob,
                "created_utc": prev.get("created_utc", now) if prev else now,
                "updated_utc": now,
                "rotated_count": (int(prev.get("rotated_count", 0)) + 1) if prev else 1,
                "revoked": False,
                "revoked_utc": None,
                "metadata": dict(prev.get("metadata") or {}) if prev else {},
            }
            bucket[kid] = entry
            _atomic_write_vault(self.store_path, vault)
            self._append_audit_locked(
                action="rotate",
                category=cat,
                key_id=kid,
                actor=actor,
                fingerprint=fp,
            )
            return val, self._record_from_entry(cat, kid, entry)

    def revoke_secret(
        self,
        category: str,
        key_id: str,
        *,
        reason: str = "",
        actor: str = "local_admin",
    ) -> bool:
        """Permanently revoke a secret and scrub its ciphertext while preserving audit metadata."""
        cat = _validate_category(category)
        kid = _validate_key_id(key_id)
        with self._lock:
            vault = self._load_raw_locked()
            bucket = vault["categories"][cat]
            entry = bucket.get(kid)
            if not isinstance(entry, dict):
                return False
            now = _utc_now_iso()
            fp = str(entry.get("fingerprint") or "")
            entry["ciphertext"] = ""
            entry["revoked"] = True
            entry["revoked_utc"] = now
            entry["updated_utc"] = now
            _atomic_write_vault(self.store_path, vault)
            self._append_audit_locked(
                action="revoke",
                category=cat,
                key_id=kid,
                actor=actor,
                fingerprint=fp,
                reason=reason,
            )
            return True

    def delete_secret(
        self,
        category: str,
        key_id: str,
        *,
        actor: str = "local_admin",
    ) -> bool:
        """Delete a secret entry from the vault completely."""
        cat = _validate_category(category)
        kid = _validate_key_id(key_id)
        with self._lock:
            vault = self._load_raw_locked()
            bucket = vault["categories"][cat]
            entry = bucket.pop(kid, None)
            if not isinstance(entry, dict):
                return False
            _atomic_write_vault(self.store_path, vault)
            self._append_audit_locked(
                action="delete",
                category=cat,
                key_id=kid,
                actor=actor,
                fingerprint=str(entry.get("fingerprint") or ""),
            )
            return True

    def list_records(
        self,
        category: Optional[str] = None,
        *,
        include_revoked: bool = True,
    ) -> List[Dict[str, Any]]:
        """List safe metadata records (never returns raw secrets or ciphertexts)."""
        cats = (_validate_category(category),) if category is not None else CREDENTIAL_CATEGORIES
        with self._lock:
            vault = self._load_raw_locked()
            out: List[Dict[str, Any]] = []
            for cat in cats:
                bucket = vault["categories"].get(cat) or {}
                for kid in sorted(bucket.keys()):
                    entry = bucket[kid]
                    if not isinstance(entry, dict):
                        continue
                    if not include_revoked and entry.get("revoked"):
                        continue
                    out.append(self._record_from_entry(cat, kid, entry).to_safe_dict())
            return out

    def read_audit_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return recent credential lifecycle audit records (never contains raw secrets)."""
        with self._lock:
            if not self.audit_log_path.is_file():
                return []
            lines = self.audit_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            records: List[Dict[str, Any]] = []
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item)
                except Exception:
                    continue
            if limit and limit > 0:
                return records[-int(limit) :]
            return records


def _sanitize_metadata(metadata: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(metadata, dict):
        return {}
    banned = ("secret", "token", "password", "api_key", "apikey", "authorization", "ciphertext")
    clean: Dict[str, Any] = {}
    for k, v in metadata.items():
        ks = str(k).strip()
        if not ks:
            continue
        if any(b in ks.lower() for b in banned):
            continue
        if isinstance(v, (str, int, float, bool)) or v is None:
            clean[ks] = v
        elif isinstance(v, list):
            clean[ks] = [str(x) for x in v[:50]]
    return clean


def get_persisted_server_token_path(vault_path: Optional[str | Path] = None) -> Path:
    """Out-of-workspace encrypted file storing the persistent MCP server master Bearer token."""
    base = (
        Path(vault_path).expanduser().resolve().parent
        if vault_path is not None and str(vault_path).strip()
        else get_default_credential_vault_path().parent
    )
    return base / "server_master_token.json"


def load_persisted_server_token(vault_path: Optional[str | Path] = None) -> Optional[str]:
    """Load the persisted MCP server Bearer token (decrypted via Windows DPAPI or POSIX 0600)."""
    target = get_persisted_server_token_path(vault_path)
    if not target.is_file():
        return None
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        cipher = str(raw.get("ciphertext") or "").strip()
        if not cipher:
            return None
        token = _decrypt_secret_payload(cipher).strip()
        return token or None
    except Exception:
        return None


def save_persisted_server_token(
    token: str,
    *,
    vault_path: Optional[str | Path] = None,
    force_backend: Optional[str] = None,
) -> Path:
    """Atomically persist the MCP server Bearer token encrypted outside workspaces so it never auto-regenerates."""
    cleaned = str(token or "").strip()
    if not cleaned:
        raise ValueError("Server token must not be empty.")
    target = get_persisted_server_token_path(vault_path)
    backend = force_backend or ("win32_dpapi" if sys.platform == "win32" else "posix_mode_0600")
    used_backend, cipher = _encrypt_secret_payload(cleaned, backend=backend)
    payload = {
        "schema_version": 1,
        "backend": used_backend,
        "fingerprint": _fingerprint_secret(cleaned),
        "updated_utc": _utc_now_iso(),
        "ciphertext": cipher,
    }
    _atomic_write_vault(target, payload)
    return target
