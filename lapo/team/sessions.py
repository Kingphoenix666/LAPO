"""
Isolated Member Session Workspaces for LAPO TeamHub (Phase C2 — SES-01..03).

Architecture & Security invariants (ADR-001-TEAM-VSCODE §2.6 #13):
- Every member/session workspace lives strictly under:
    `<LAPO_DATA_DIR>/sessions/<ws_hash>/<session_id>/`
  using high-entropy `session_id = f"sess_{secrets.token_urlsafe(24)}"` — NEVER in OS `%TEMP%`
  and NEVER nested inside the Canonical Project Folder.
- Git repositories:
  - Preflight runs `git status --porcelain` (`shell=False`).
  - Clean Canonical tree -> creates isolated `git worktree` on branch `lapo/session/<session_id>`
    pinned to `base_commit`, disabling untrusted hooks execution (`core.hooksPath` null/empty)
    and excluding submodules/symlinks.
  - Dirty Canonical tree -> fails closed with `status="canonical_dirty"` by default, OR when
    `allow_dirty_snapshot=True` creates an explicit hashed Working-Tree Snapshot base.
- Non-Git repositories:
  - Creates a locked Managed Snapshot enforcing `read_allow_globs`, secret denylist,
    and symlink/junction rejection, persisting `base_manifest.json` with SHA-256 of every file.
- Canonical Project Folder is NEVER mutated by Session operations; changes enter Canonical
  exclusively through the 11-step `PromotionService`.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import subprocess
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from lapo.config import atomic_write_json, read_json_safe
from lapo.mcp.credentials import _resolve_lapo_data_dir
from lapo.mcp.policies import match_glob_patterns
from lapo.review.journal import shared_interprocess_lock
from lapo.team.models import utc_now_iso
from lapo.tools.tool_schemas import PROTECTED_ROOT_NAMES, is_sensitive_file_name

# Session lifecycle states
SESSION_ACTIVE = "ACTIVE"
SESSION_VALIDATING = "VALIDATING"
SESSION_APPROVED = "APPROVED"
SESSION_PROMOTED = "PROMOTED"
SESSION_REJECTED = "REJECTED"
SESSION_CONFLICT = "CONFLICT"
SESSION_CLOSED = "CLOSED"

_SKIP_DIR_NAMES = frozenset({
    ".git",
    ".orchestrator",
    "backup",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    ".venv_mcp",
    ".venv_laya",
    "node_modules",
}) | set(PROTECTED_ROOT_NAMES)


def get_default_sessions_root() -> Path:
    """Canonical out-of-workspace managed sessions storage under `<LAPO_DATA_DIR>/sessions/`."""
    return (_resolve_lapo_data_dir() / "sessions").resolve()


def _workspace_hash(canonical_dir: Path) -> str:
    norm = str(canonical_dir.expanduser().resolve()).lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if hasattr(os.path, "isjunction") and os.path.isjunction(str(path)):  # Python 3.12+ Windows
            return True
    except OSError:
        return True
    return False


def _normalize_rel_posix(rel_path: str) -> str:
    raw = str(rel_path or "").strip().replace("\\", "/")
    if not raw or "\x00" in raw or raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise PermissionError(f"Invalid or absolute path blocked: {rel_path!r}")
    parts = [p for p in raw.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise PermissionError(f"Path traversal blocked: {rel_path!r}")
    return "/".join(parts)


def _check_path_allowed_in_session(
    rel_posix: str,
    *,
    read_allow_globs: Sequence[str] = (),
    write_allow_globs: Sequence[str] = (),
    write_deny_globs: Sequence[str] = (),
    for_write: bool = False,
) -> None:
    parts = rel_posix.split("/")
    if parts[0] in _SKIP_DIR_NAMES:
        raise PermissionError(f"Protected internal directory '{parts[0]}' is off-limits.")
    fname = parts[-1]
    if fname == "user_request.json" or fname.startswith("readed_user_request_") or is_sensitive_file_name(fname):
        raise PermissionError(f"Sensitive/credential file '{rel_posix}' is blocked in Session Workspaces.")
    if read_allow_globs and not match_glob_patterns(rel_posix, read_allow_globs):
        raise PermissionError(f"Path '{rel_posix}' is outside session read_allow_globs scope.")
    if for_write:
        if write_deny_globs and match_glob_patterns(rel_posix, write_deny_globs):
            raise PermissionError(f"Path '{rel_posix}' is blocked by write_deny_globs.")
        if write_allow_globs and not match_glob_patterns(rel_posix, write_allow_globs):
            raise PermissionError(f"Path '{rel_posix}' is outside write_allow_globs.")


def _scan_directory_manifest(
    root_dir: Path,
    *,
    read_allow_globs: Sequence[str] = (),
    max_file_bytes: int = 20 * 1024 * 1024,
) -> Dict[str, Dict[str, Any]]:
    """Walk `root_dir` safely (rejecting symlinks/junctions & secrets) and return `{rel_posix: {sha256, size}}`."""
    manifest: Dict[str, Dict[str, Any]] = {}
    root = root_dir.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur = Path(dirpath)
        # Prune protected dirs & symlinks/junctions in-place
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d in _SKIP_DIR_NAMES:
                continue
            cand_dir = cur / d
            if _is_symlink_or_junction(cand_dir):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname == "user_request.json" or fname.startswith("readed_user_request_") or is_sensitive_file_name(fname):
                continue
            fpath = cur / fname
            if _is_symlink_or_junction(fpath):
                continue
            try:
                rel = fpath.relative_to(root).as_posix()
            except ValueError:
                continue
            if read_allow_globs and not match_glob_patterns(rel, read_allow_globs):
                continue
            try:
                size = fpath.stat().st_size
                if size > max_file_bytes:
                    continue
                digest = _sha256_file(fpath)
            except OSError:
                continue
            manifest[rel] = {"sha256": digest, "size": int(size)}
    return manifest


def _run_git(repo_dir: Path, args: Sequence[str], *, timeout_s: float = 30.0) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    # Disable any untrusted git hooks or external credential helpers during worktree operations
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", "-c", "core.hooksPath=", "-c", "submodule.recurse=false", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        timeout=timeout_s,
        shell=False,
        env=env,
    )


@dataclass
class SessionRecord:
    session_id: str
    workspace_alias: str
    canonical_dir: str
    session_dir: str
    meta_dir: str
    owner_actor_id: str
    device_id: str = ""
    isolation_mode: str = "managed_snapshot"  # "git_worktree" | "git_dirty_snapshot" | "managed_snapshot"
    git_branch: str = ""
    base_commit: str = ""
    base_manifest_sha256: str = ""
    state: str = SESSION_ACTIVE
    read_allow_globs: List[str] = field(default_factory=list)
    write_allow_globs: List[str] = field(default_factory=list)
    write_deny_globs: List[str] = field(default_factory=list)
    created_utc: str = field(default_factory=utc_now_iso)
    updated_utc: str = field(default_factory=utc_now_iso)
    last_change_set_sha256: str = ""
    last_promotion_id: str = ""
    conflict_paths: List[str] = field(default_factory=list)
    retention_keep_until_utc: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "SessionRecord":
        return cls(
            session_id=str(raw.get("session_id") or ""),
            workspace_alias=str(raw.get("workspace_alias") or ""),
            canonical_dir=str(raw.get("canonical_dir") or ""),
            session_dir=str(raw.get("session_dir") or ""),
            meta_dir=str(raw.get("meta_dir") or ""),
            owner_actor_id=str(raw.get("owner_actor_id") or ""),
            device_id=str(raw.get("device_id") or ""),
            isolation_mode=str(raw.get("isolation_mode") or "managed_snapshot"),
            git_branch=str(raw.get("git_branch") or ""),
            base_commit=str(raw.get("base_commit") or ""),
            base_manifest_sha256=str(raw.get("base_manifest_sha256") or ""),
            state=str(raw.get("state") or SESSION_ACTIVE),
            read_allow_globs=list(raw.get("read_allow_globs") or []),
            write_allow_globs=list(raw.get("write_allow_globs") or []),
            write_deny_globs=list(raw.get("write_deny_globs") or []),
            created_utc=str(raw.get("created_utc") or utc_now_iso()),
            updated_utc=str(raw.get("updated_utc") or utc_now_iso()),
            last_change_set_sha256=str(raw.get("last_change_set_sha256") or ""),
            last_promotion_id=str(raw.get("last_promotion_id") or ""),
            conflict_paths=list(raw.get("conflict_paths") or []),
            retention_keep_until_utc=raw.get("retention_keep_until_utc"),
        )


class SessionManager:
    """
    Creates, isolates, tracks, diffs, and cleans up Member Session Workspaces
    under `<LAPO_DATA_DIR>/sessions/<ws_hash>/<session_id>/`.
    """

    def __init__(self, sessions_root: Optional[str | Path] = None) -> None:
        self.sessions_root: Path = (
            Path(sessions_root).expanduser().resolve()
            if sessions_root is not None
            else get_default_sessions_root()
        )
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        self.index_path: Path = self.sessions_root / "sessions_index.json"
        self.lock_path: Path = self.sessions_root / ".sessions.lock"
        self._lock = threading.RLock()

    def _load_index_locked(self) -> Dict[str, Any]:
        raw = read_json_safe(self.index_path, default=None)
        if not isinstance(raw, dict):
            return {"schema_version": 1, "sessions": {}}
        if not isinstance(raw.get("sessions"), dict):
            raw["sessions"] = {}
        return raw

    def _save_index_locked(self, data: Dict[str, Any]) -> None:
        data["updated_utc"] = utc_now_iso()
        atomic_write_json(self.index_path, data)

    def _ensure_not_inside_canonical(self, canonical: Path, candidate: Path) -> None:
        try:
            candidate.resolve().relative_to(canonical.resolve())
            raise ValueError(
                f"Security invariant violated: Session workspace '{candidate}' cannot reside inside Canonical '{canonical}'."
            )
        except ValueError as err:
            if "Security invariant violated" in str(err):
                raise

    # ------------------------------------------------------------------
    # Session Creation (Git Worktree / Dirty Snapshot / Managed Snapshot)
    # ------------------------------------------------------------------
    def create_session(
        self,
        *,
        workspace_alias: str,
        canonical_dir: str | Path,
        owner_actor_id: str,
        device_id: str = "",
        read_allow_globs: Sequence[str] = (),
        write_allow_globs: Sequence[str] = (),
        write_deny_globs: Sequence[str] = (),
        allow_dirty_snapshot: bool = False,
    ) -> Dict[str, Any]:
        canonical = Path(canonical_dir).expanduser().resolve()
        if not canonical.is_dir():
            return {"ok": False, "status": "workspace_not_found", "error": f"Canonical workspace does not exist: {canonical}"}

        session_id = f"sess_{secrets.token_urlsafe(24)}"
        ws_hash = _workspace_hash(canonical)
        session_root = (self.sessions_root / ws_hash / session_id).resolve()
        work_dir = session_root / "workspace"
        meta_dir = session_root / "meta"
        self._ensure_not_inside_canonical(canonical, session_root)

        is_git = (canonical / ".git").exists()
        isolation_mode = "managed_snapshot"
        git_branch = ""
        base_commit = ""

        if is_git:
            st_proc = _run_git(canonical, ["status", "--porcelain"])
            if st_proc.returncode != 0:
                return {
                    "ok": False,
                    "status": "git_preflight_failed",
                    "error": f"Git preflight failed: {(st_proc.stderr or st_proc.stdout).strip()}",
                }
            head_proc = _run_git(canonical, ["rev-parse", "HEAD"])
            base_commit = (head_proc.stdout or "").strip() if head_proc.returncode == 0 else ""
            is_dirty = bool((st_proc.stdout or "").strip())

            if is_dirty and not allow_dirty_snapshot:
                return {
                    "ok": False,
                    "status": "canonical_dirty",
                    "error": (
                        "Canonical Git working tree has uncommitted or untracked changes. "
                        "Commit/stash them first, or explicitly opt into allow_dirty_snapshot=True."
                    ),
                }

            if not is_dirty and base_commit and not read_allow_globs:
                # Clean Git repo with full workspace scope -> real isolated `git worktree`
                session_root.mkdir(parents=True, exist_ok=True)
                meta_dir.mkdir(parents=True, exist_ok=True)
                git_branch = f"lapo/session/{session_id}"
                wt_proc = _run_git(canonical, ["worktree", "add", "-b", git_branch, str(work_dir), base_commit])
                if wt_proc.returncode != 0:
                    shutil.rmtree(session_root, ignore_errors=True)
                    return {
                        "ok": False,
                        "status": "git_worktree_failed",
                        "error": f"git worktree add failed: {(wt_proc.stderr or wt_proc.stdout).strip()}",
                    }
                isolation_mode = "git_worktree"
            else:
                isolation_mode = "git_dirty_snapshot" if is_dirty else "managed_snapshot"

        # Snapshot copy path (for non-Git repos, scoped `read_allow_globs`, or explicit dirty Git snapshots)
        if isolation_mode != "git_worktree":
            session_root.mkdir(parents=True, exist_ok=True)
            work_dir.mkdir(parents=True, exist_ok=True)
            meta_dir.mkdir(parents=True, exist_ok=True)
            base_scan = _scan_directory_manifest(canonical, read_allow_globs=read_allow_globs)
            for rel_posix in sorted(base_scan.keys()):
                src = canonical / rel_posix
                dst = work_dir / rel_posix
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
        else:
            base_scan = _scan_directory_manifest(work_dir, read_allow_globs=read_allow_globs)

        base_manifest_bytes = _canonical_manifest_bytes(base_scan)
        base_manifest_sha256 = _sha256_bytes(base_manifest_bytes)
        atomic_write_json(
            meta_dir / "base_manifest.json",
            {
                "schema_version": 1,
                "session_id": session_id,
                "isolation_mode": isolation_mode,
                "base_commit": base_commit,
                "base_manifest_sha256": base_manifest_sha256,
                "files": base_scan,
            },
        )

        rec = SessionRecord(
            session_id=session_id,
            workspace_alias=str(workspace_alias or canonical.name),
            canonical_dir=str(canonical),
            session_dir=str(work_dir),
            meta_dir=str(meta_dir),
            owner_actor_id=str(owner_actor_id or "local:owner"),
            device_id=str(device_id or ""),
            isolation_mode=isolation_mode,
            git_branch=git_branch,
            base_commit=base_commit,
            base_manifest_sha256=base_manifest_sha256,
            state=SESSION_ACTIVE,
            read_allow_globs=list(read_allow_globs or ()),
            write_allow_globs=list(write_allow_globs or ()),
            write_deny_globs=list(write_deny_globs or ()),
        )
        with self._lock, shared_interprocess_lock(self.lock_path):
            idx = self._load_index_locked()
            idx["sessions"][session_id] = rec.to_dict()
            self._save_index_locked(idx)
        return {"ok": True, "status": "created", "session": rec.to_dict()}

    # ------------------------------------------------------------------
    # Lookup, State Transitions & Base Manifest Access
    # ------------------------------------------------------------------
    def get_session(self, session_id: str) -> Optional[SessionRecord]:
        with self._lock:
            idx = self._load_index_locked()
            raw = idx["sessions"].get(str(session_id or "").strip())
            return SessionRecord.from_dict(raw) if isinstance(raw, dict) else None

    def list_sessions(self, *, workspace_alias: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            idx = self._load_index_locked()
            out: List[Dict[str, Any]] = []
            for sid in sorted(idx["sessions"].keys()):
                raw = idx["sessions"][sid]
                if not isinstance(raw, dict):
                    continue
                if workspace_alias and str(raw.get("workspace_alias") or "") != workspace_alias:
                    continue
                out.append(SessionRecord.from_dict(raw).to_dict())
            return out

    def load_base_manifest(self, session_id: str) -> Dict[str, Dict[str, Any]]:
        rec = self.get_session(session_id)
        if rec is None:
            raise KeyError(f"Unknown session '{session_id}'.")
        data = read_json_safe(Path(rec.meta_dir) / "base_manifest.json", default=None)
        if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
            return {}
        return dict(data["files"])

    def update_session_state(
        self,
        session_id: str,
        new_state: str,
        *,
        last_change_set_sha256: Optional[str] = None,
        last_promotion_id: Optional[str] = None,
        conflict_paths: Optional[Sequence[str]] = None,
    ) -> SessionRecord:
        with self._lock, shared_interprocess_lock(self.lock_path):
            idx = self._load_index_locked()
            raw = idx["sessions"].get(session_id)
            if not isinstance(raw, dict):
                raise KeyError(f"Unknown session '{session_id}'.")
            rec = SessionRecord.from_dict(raw)
            rec.state = str(new_state)
            rec.updated_utc = utc_now_iso()
            if last_change_set_sha256 is not None:
                rec.last_change_set_sha256 = str(last_change_set_sha256)
            if last_promotion_id is not None:
                rec.last_promotion_id = str(last_promotion_id)
            if conflict_paths is not None:
                rec.conflict_paths = list(conflict_paths)
            idx["sessions"][session_id] = rec.to_dict()
            self._save_index_locked(idx)
            return rec

    # ------------------------------------------------------------------
    # Strictly Confined Session File Read / Write / Delete
    # ------------------------------------------------------------------
    def _resolve_session_file(self, rec: SessionRecord, rel_path: str, *, for_write: bool) -> Tuple[Path, str]:
        rel_posix = _normalize_rel_posix(rel_path)
        _check_path_allowed_in_session(
            rel_posix,
            read_allow_globs=rec.read_allow_globs,
            write_allow_globs=rec.write_allow_globs,
            write_deny_globs=rec.write_deny_globs,
            for_write=for_write,
        )
        root = Path(rec.session_dir).resolve()
        candidate = root / rel_posix
        # Walk parents to prevent symlink/junction traversal
        cur = root
        for part in rel_posix.split("/"):
            cur = cur / part
            if cur.exists() and _is_symlink_or_junction(cur):
                raise PermissionError(f"Symlink/junction blocked inside session: '{rel_posix}'.")
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            raise PermissionError(f"Path escapes session workspace: '{rel_path}'.")
        return resolved, rel_posix

    def read_session_file(self, session_id: str, rel_path: str) -> Dict[str, Any]:
        rec = self.get_session(session_id)
        if rec is None:
            return {"ok": False, "status": "session_not_found", "error": f"Unknown session '{session_id}'."}
        try:
            fpath, norm = self._resolve_session_file(rec, rel_path, for_write=False)
        except PermissionError as err:
            return {"ok": False, "status": "denied", "error": str(err)}
        if not fpath.is_file():
            return {"ok": False, "status": "not_found", "error": f"File '{norm}' not found in session."}
        raw_bytes = fpath.read_bytes()
        content = raw_bytes.decode("utf-8", errors="replace")
        return {
            "ok": True,
            "session_id": session_id,
            "path": norm,
            "content": content,
            "sha256": _sha256_bytes(raw_bytes),
        }

    def write_session_file(
        self,
        session_id: str,
        rel_path: str,
        content: str,
        *,
        actor_id: str,
    ) -> Dict[str, Any]:
        with self._lock, shared_interprocess_lock(self.lock_path):
            rec = self.get_session(session_id)
            if rec is None:
                return {"ok": False, "status": "session_not_found", "error": f"Unknown session '{session_id}'."}
            if rec.owner_actor_id != actor_id and actor_id != "local:owner":
                return {
                    "ok": False,
                    "status": "session_owner_mismatch",
                    "error": f"Session '{session_id}' belongs to '{rec.owner_actor_id}', not '{actor_id}'.",
                }
            if rec.state != SESSION_ACTIVE:
                return {
                    "ok": False,
                    "status": "session_frozen",
                    "error": f"Session '{session_id}' is in state '{rec.state}' and cannot accept edits.",
                }
            try:
                fpath, norm = self._resolve_session_file(rec, rel_path, for_write=True)
            except PermissionError as err:
                return {"ok": False, "status": "denied", "error": str(err)}
            fpath.parent.mkdir(parents=True, exist_ok=True)
            data = content.encode("utf-8")
            fpath.write_bytes(data)
            return {
                "ok": True,
                "status": "written",
                "change_scope": "session_only",
                "session_id": session_id,
                "path": norm,
                "sha256": _sha256_bytes(data),
                "size": len(data),
            }

    def delete_session_file(
        self,
        session_id: str,
        rel_path: str,
        *,
        actor_id: str,
    ) -> Dict[str, Any]:
        with self._lock, shared_interprocess_lock(self.lock_path):
            rec = self.get_session(session_id)
            if rec is None:
                return {"ok": False, "status": "session_not_found", "error": f"Unknown session '{session_id}'."}
            if rec.owner_actor_id != actor_id and actor_id != "local:owner":
                return {
                    "ok": False,
                    "status": "session_owner_mismatch",
                    "error": f"Session '{session_id}' belongs to '{rec.owner_actor_id}', not '{actor_id}'.",
                }
            if rec.state != SESSION_ACTIVE:
                return {
                    "ok": False,
                    "status": "session_frozen",
                    "error": f"Session '{session_id}' is in state '{rec.state}' and cannot accept deletions.",
                }
            try:
                fpath, norm = self._resolve_session_file(rec, rel_path, for_write=True)
            except PermissionError as err:
                return {"ok": False, "status": "denied", "error": str(err)}
            if not fpath.is_file():
                return {"ok": False, "status": "not_found", "error": f"File '{norm}' does not exist in session."}
            fpath.unlink()
            return {
                "ok": True,
                "status": "deleted",
                "change_scope": "session_only",
                "session_id": session_id,
                "path": norm,
            }

    # ------------------------------------------------------------------
    # Deterministic Changeset Computation (Create / Modify / Delete / Rename)
    # ------------------------------------------------------------------
    def compute_changeset(self, session_id: str) -> Dict[str, Any]:
        """
        Compare current isolated session directory against its pinned `base_manifest` and return
        a deterministic operations list (Create / Modify / Delete / Rename) + `change_set_sha256`.
        """
        rec = self.get_session(session_id)
        if rec is None:
            raise KeyError(f"Unknown session '{session_id}'.")
        base_files = self.load_base_manifest(session_id)
        curr_files = _scan_directory_manifest(Path(rec.session_dir), read_allow_globs=rec.read_allow_globs)

        created: Dict[str, Dict[str, Any]] = {}
        deleted: Dict[str, Dict[str, Any]] = {}
        ops: List[Dict[str, Any]] = []

        for path in sorted(set(base_files.keys()) | set(curr_files.keys())):
            in_base = path in base_files
            in_curr = path in curr_files
            if in_base and in_curr:
                if base_files[path]["sha256"] != curr_files[path]["sha256"]:
                    ops.append(
                        {
                            "op": "modify",
                            "path": path,
                            "before_sha256": base_files[path]["sha256"],
                            "after_sha256": curr_files[path]["sha256"],
                            "size": curr_files[path]["size"],
                        }
                    )
            elif in_curr and not in_base:
                created[path] = curr_files[path]
            elif in_base and not in_curr:
                deleted[path] = base_files[path]

        # Detect exact-content renames (1-to-1 SHA-256 match between deleted and created paths)
        matched_created = set()
        matched_deleted = set()
        for del_path in sorted(deleted.keys()):
            del_sha = deleted[del_path]["sha256"]
            candidates = [
                c_path
                for c_path in sorted(created.keys())
                if c_path not in matched_created and created[c_path]["sha256"] == del_sha
            ]
            if len(candidates) == 1:
                c_path = candidates[0]
                matched_deleted.add(del_path)
                matched_created.add(c_path)
                ops.append(
                    {
                        "op": "rename",
                        "from_path": del_path,
                        "path": c_path,
                        "before_sha256": del_sha,
                        "after_sha256": created[c_path]["sha256"],
                        "size": created[c_path]["size"],
                    }
                )

        for c_path in sorted(created.keys()):
            if c_path not in matched_created:
                ops.append(
                    {
                        "op": "create",
                        "path": c_path,
                        "before_sha256": "",
                        "after_sha256": created[c_path]["sha256"],
                        "size": created[c_path]["size"],
                    }
                )
        for d_path in sorted(deleted.keys()):
            if d_path not in matched_deleted:
                ops.append(
                    {
                        "op": "delete",
                        "path": d_path,
                        "before_sha256": deleted[d_path]["sha256"],
                        "after_sha256": "",
                        "size": 0,
                    }
                )

        ops.sort(key=lambda item: (item["path"], item["op"], item.get("from_path", "")))
        canonical_payload = _canonical_manifest_bytes(
            {
                "session_id": session_id,
                "base_manifest_sha256": rec.base_manifest_sha256,
                "operations": ops,
            }
        )
        change_set_sha256 = _sha256_bytes(canonical_payload)
        return {
            "ok": True,
            "session_id": session_id,
            "base_manifest_sha256": rec.base_manifest_sha256,
            "change_set_sha256": change_set_sha256,
            "operation_count": len(ops),
            "operations": ops,
        }

    # ------------------------------------------------------------------
    # Retention-Aware Cleanup
    # ------------------------------------------------------------------
    def cleanup_session(self, session_id: str, *, force: bool = False) -> Dict[str, Any]:
        with self._lock, shared_interprocess_lock(self.lock_path):
            idx = self._load_index_locked()
            raw = idx["sessions"].get(session_id)
            if not isinstance(raw, dict):
                return {"ok": False, "status": "not_found", "error": f"Unknown session '{session_id}'."}
            rec = SessionRecord.from_dict(raw)
            if not force and rec.state in (SESSION_ACTIVE, SESSION_VALIDATING, SESSION_APPROVED):
                return {
                    "ok": False,
                    "status": "session_in_use",
                    "error": f"Cannot cleanup session in active/in-flight state '{rec.state}' without force=True.",
                }
            work_dir = Path(rec.session_dir)
            session_root = work_dir.parent
            canonical = Path(rec.canonical_dir)
            if rec.isolation_mode == "git_worktree" and canonical.is_dir():
                _run_git(canonical, ["worktree", "remove", "--force", str(work_dir)])
                if rec.git_branch:
                    _run_git(canonical, ["branch", "-D", rec.git_branch])
            if session_root.exists():
                shutil.rmtree(session_root, ignore_errors=True)
            rec.state = SESSION_CLOSED
            rec.updated_utc = utc_now_iso()
            idx["sessions"][session_id] = rec.to_dict()
            self._save_index_locked(idx)
            return {"ok": True, "status": "cleaned", "session_id": session_id}


def _canonical_manifest_bytes(obj: Any) -> bytes:
    import json

    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
