"""
Path confinement, symlink escape checks, content safety validation, and locked-file
terminal side-effect guards (`auto_restore`, `quarantine`, `warn_only`) for `WorkspaceTools`.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from lapo.config import RuntimeConfig
from lapo.events import EventBus, EventType
from lapo.models import atomic_write_json, read_json_safe, sha256_file, utc_now_iso
from lapo.tools.tool_schemas import (
    COMPACTION_STUB_PREFIXES,
    COMPACTION_STUB_RECEIPT_RE,
    PLACEHOLDER_MARKERS,
    PLACEHOLDER_MAX_CHARS,
    PROTECTED_ROOT_NAMES,
    TERMINAL_LOG_NAME_RE,
    is_sensitive_file_name,
)


def is_inside_snapshot_backup_root(config: RuntimeConfig, resolved: Path) -> bool:
    try:
        snap_root = config.snapshot_backups_root.resolve()
        resolved.relative_to(snap_root)
        return True
    except Exception:
        return False


def is_inside_state_root(config: RuntimeConfig, resolved: Path) -> bool:
    """Return True if `resolved` points inside LAPO's configured orchestrator state root."""
    try:
        state_root = config.orchestrator_dir.resolve()
        resolved.relative_to(state_root)
        return True
    except Exception:
        return False


def check_no_symlink_escape(base: Path, candidate: Path) -> None:
    """Walk every ancestor from base to candidate and reject symlinks escaping base."""
    cur = base
    try:
        rel_parts = candidate.relative_to(base).parts
    except ValueError:
        raise PermissionError("Path escapes allowed root directory.")

    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            resolved_link = cur.resolve()
            try:
                resolved_link.relative_to(base)
            except ValueError:
                raise PermissionError(f"Symlink escape blocked: '{part}' points outside root.")


def resolve_workspace_path(
    config: RuntimeConfig,
    workspace_root: Path,
    rel_path: str,
    allow_root: bool = False,
) -> Tuple[Path, str]:
    # Normalize the configured root first. On Windows, the same directory can
    # be exposed through an 8.3 short name (for example, RUNNER~1) while
    # Path.resolve() returns its long name. Comparing those different spellings
    # with relative_to() incorrectly rejects valid paths.
    workspace_root = Path(workspace_root).resolve()

    raw = (rel_path or "").strip()
    if not raw or "\x00" in raw:
        raise PermissionError("Empty or invalid file path.")

    candidate = workspace_root / raw
    resolved = candidate.resolve()

    try:
        rel = resolved.relative_to(workspace_root)
    except ValueError:
        raise PermissionError(f"Path traversal blocked: '{rel_path}' resolves outside workspace.")

    check_no_symlink_escape(workspace_root, candidate)

    rel_posix = rel.as_posix()
    if rel_posix == ".":
        if allow_root:
            return resolved, "."
        raise PermissionError("Operation requires a file or subdirectory path, not workspace root.")

    top_part = rel.parts[0]
    if (
        top_part in PROTECTED_ROOT_NAMES
        or is_inside_snapshot_backup_root(config, resolved)
        or is_inside_state_root(config, resolved)
    ):
        raise PermissionError(
            f"Access denied: '{top_part}' is a protected internal directory off-limits to model tools."
        )

    if rel.name == "user_request.json" or rel.name.startswith("readed_user_request_"):
        raise PermissionError(
            "Access denied: Live user request control files cannot be accessed directly by model tools."
        )

    if is_sensitive_file_name(rel.name):
        raise PermissionError(
            f"Access denied: '{rel.name}' is a protected sensitive/credential file off-limits to model and MCP tools."
        )

    return resolved, rel_posix


def resolve_skills_path(
    skills_root: Optional[Path],
    rel_path: str,
    allow_root: bool = False,
) -> Tuple[Path, str]:
    if not skills_root:
        raise FileNotFoundError("No Skills directory is configured for this project.")

    # Use one canonical spelling for both the allowed root and resolved target.
    # This avoids false path-traversal failures on Windows when the original
    # root uses an 8.3 short path and resolve() returns the long path.
    skills_root = Path(skills_root).resolve()
    if not skills_root.is_dir():
        raise FileNotFoundError("No Skills directory is configured for this project.")

    raw = (rel_path or ".").strip()
    if "\x00" in raw:
        raise PermissionError("Invalid skills path.")

    candidate = skills_root / raw
    resolved = candidate.resolve()

    try:
        rel = resolved.relative_to(skills_root)
    except ValueError:
        raise PermissionError(f"Skills path traversal blocked: '{rel_path}'.")

    check_no_symlink_escape(skills_root, candidate)

    rel_posix = rel.as_posix()
    if rel_posix == "." and not allow_root:
        raise PermissionError("Specify a file inside the Skills directory.")
    return resolved, rel_posix


def resolve_readonly_terminal_log(
    config: RuntimeConfig,
    workspace_root: Path,
    rel_path: str,
) -> Optional[Tuple[Path, str]]:
    """Allow read-only access solely to LAPO-saved terminal logs in <state_root>/logs/terminal_*.log."""
    del workspace_root  # Resolved directly against config.logs_dir so external State Root works seamlessly.
    norm = (rel_path or "").strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    prefix = ".orchestrator/logs/"
    if not norm.startswith(prefix + "terminal_"):
        return None

    fname = norm[len(prefix):]
    if "/" in fname or "\\" in fname or not TERMINAL_LOG_NAME_RE.fullmatch(fname):
        raise PermissionError("Access denied: only terminal_*.log files may be read from .orchestrator/logs.")

    logs_root = config.logs_dir.resolve()
    candidate = logs_root / fname
    resolved = candidate.resolve()
    try:
        rel_to_logs = resolved.relative_to(logs_root)
    except ValueError:
        raise PermissionError("Terminal log path traversal blocked.")
    if len(rel_to_logs.parts) != 1 or not TERMINAL_LOG_NAME_RE.fullmatch(rel_to_logs.parts[0]):
        raise PermissionError("Access denied: only terminal_*.log files may be read from .orchestrator/logs.")
    check_no_symlink_escape(logs_root, candidate)
    return resolved, f".orchestrator/logs/{rel_to_logs.parts[0]}"


def validate_content_safety(config: RuntimeConfig, content: str) -> None:
    stripped = content.lstrip()
    if any(stripped.startswith(p) for p in COMPACTION_STUB_PREFIXES) or COMPACTION_STUB_RECEIPT_RE.search(content):
        raise ValueError(
            "COMPACTION_STUB_BLOCKED: Refused to write LAPO history compaction placeholder text to disk. "
            "Do NOT copy or imitate '[ORCHESTRATOR COMPACTED ...]' or '[compacted from history: ...]' stubs "
            "into write_file or patch_file. Regenerate the complete real file content from scratch "
            "(or call read_file first if modifying an existing file) and retry."
        )
    encoded = content.encode("utf-8")
    if len(encoded) > config.max_file_size_bytes:
        raise ValueError(
            f"File exceeds configured size limit ({len(encoded)} > {config.max_file_size_bytes} bytes)."
        )


def is_placeholder_file(path: Path) -> bool:
    if not path.is_file():
        return False
    size = path.stat().st_size
    if size == 0:
        return True
    if size <= PLACEHOLDER_MAX_CHARS:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text or any(marker in text for marker in PLACEHOLDER_MARKERS):
            return True
    return False


def backup_existing_file(config: RuntimeConfig, target: Path, rel_posix: str) -> Optional[str]:
    if not target.is_file() or target.stat().st_size == 0:
        return None
    config.backups_dir.mkdir(parents=True, exist_ok=True)
    safe_name = rel_posix.replace("/", "__").replace("\\", "__")
    stamp = int(time.time() * 1000)
    backup_path = config.backups_dir / f"{stamp}_{safe_name}"
    shutil.copy2(target, backup_path)
    return backup_path.name


LOCK_SNAPSHOT_CHUNK_SIZE = 65536
LOCK_SNAPSHOT_SCHEMA_VERSION = 1
LOCK_SNAPSHOT_DIRNAME = "_lock_snapshots"
LOCK_SNAPSHOT_MANIFEST_NAME = "manifest.json"


class LockedFileSnapshotError(RuntimeError):
    """Fail-closed error raised when locked-file snapshot creation, validation, or restore fails."""


@dataclass
class LockedFileSnapshotEntry:
    rel_path: str
    workspace_path: Path
    snapshot_path: Path
    snapshot_filename: str
    expected_sha256: str
    size_bytes: int
    owner_phase_id: Optional[int] = None


@dataclass
class LockedFileSnapshot:
    snapshot_dir: Optional[Path] = None
    manifest_path: Optional[Path] = None
    workspace_root: Optional[Path] = None
    entries: Dict[str, LockedFileSnapshotEntry] = field(default_factory=dict)
    manifest_sha256: str = ""
    created_at: str = ""

    def __bool__(self) -> bool:
        return bool(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def cleanup(self) -> None:
        if self.snapshot_dir is not None:
            try:
                shutil.rmtree(self.snapshot_dir, ignore_errors=True)
            except Exception:
                pass


def _stream_copy_and_hash(
    src: Path,
    dst: Path,
    *,
    chunk_size: int = LOCK_SNAPSHOT_CHUNK_SIZE,
) -> Tuple[str, int]:
    """Stream `src` to `dst` in bounded chunks while computing SHA-256 and exact byte length."""
    hasher = hashlib.sha256()
    total_bytes = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as src_fh, dst.open("wb") as dst_fh:
        for chunk in iter(lambda: src_fh.read(chunk_size), b""):
            hasher.update(chunk)
            dst_fh.write(chunk)
            total_bytes += len(chunk)
        dst_fh.flush()
    return hasher.hexdigest(), total_bytes


def _is_valid_sha256_hex(value: str) -> bool:
    if len(value) != 64:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def _validate_snapshot_manifest(snapshot: LockedFileSnapshot) -> Dict[str, Dict[str, Any]]:
    """Verify the on-disk snapshot manifest integrity before trusting any snapshot payload."""
    if snapshot.snapshot_dir is None or snapshot.manifest_path is None:
        raise LockedFileSnapshotError(
            "LOCK_SNAPSHOT_UNVERIFIED: Snapshot has no on-disk manifest; refusing unverified restore."
        )
    if snapshot.manifest_path.is_symlink() or not snapshot.manifest_path.is_file():
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_MANIFEST_MISSING: Snapshot manifest '{snapshot.manifest_path.name}' is missing or invalid."
        )
    try:
        actual_manifest_sha = sha256_file(snapshot.manifest_path)
    except OSError as err:
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_MANIFEST_UNREADABLE: Cannot read snapshot manifest: {err}"
        ) from err
    if not snapshot.manifest_sha256 or actual_manifest_sha != snapshot.manifest_sha256:
        raise LockedFileSnapshotError(
            "LOCK_SNAPSHOT_MANIFEST_TAMPERED: Snapshot manifest SHA-256 mismatch; refusing restore."
        )
    manifest = read_json_safe(snapshot.manifest_path)
    if not isinstance(manifest, dict):
        raise LockedFileSnapshotError(
            "LOCK_SNAPSHOT_MANIFEST_CORRUPT: Snapshot manifest JSON is unreadable or corrupted."
        )
    if manifest.get("schema_version") != LOCK_SNAPSHOT_SCHEMA_VERSION:
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_SCHEMA_MISMATCH: Unsupported snapshot schema_version={manifest.get('schema_version')!r}."
        )
    raw_entries = manifest.get("entries")
    if not isinstance(raw_entries, dict):
        raise LockedFileSnapshotError(
            "LOCK_SNAPSHOT_MANIFEST_CORRUPT: Manifest 'entries' mapping is missing."
        )
    if set(raw_entries.keys()) != set(snapshot.entries.keys()):
        raise LockedFileSnapshotError(
            "LOCK_SNAPSHOT_MANIFEST_INCONSISTENT: Manifest entry keys do not match active snapshot."
        )
    for rel, entry in snapshot.entries.items():
        m_entry = raw_entries.get(rel)
        if not isinstance(m_entry, dict):
            raise LockedFileSnapshotError(
                f"LOCK_SNAPSHOT_MANIFEST_INCONSISTENT: Invalid manifest entry for '{rel}'."
            )
        if (
            str(m_entry.get("sha256") or "") != entry.expected_sha256
            or int(m_entry.get("size_bytes", -1)) != entry.size_bytes
            or str(m_entry.get("snapshot_file") or "") != entry.snapshot_filename
        ):
            raise LockedFileSnapshotError(
                f"LOCK_SNAPSHOT_MANIFEST_INCONSISTENT: Manifest metadata mismatch for '{rel}'."
            )
    return raw_entries


def snapshot_locked_files(
    config: RuntimeConfig,
    workspace_root: Path,
    lock_manager: Any,
) -> LockedFileSnapshot:
    """
    Create a canonical, disk-backed streaming snapshot of every locked file prior to
    executing a terminal command. Never buffers full files in RAM and fails closed on
    storage errors, unreadable/missing locked files, symlink escapes, or pre-existing
    SHA-256 integrity mismatches.
    """
    workspace_root = Path(workspace_root).resolve()
    if lock_manager is None or not hasattr(lock_manager, "list_locks_dicts"):
        return LockedFileSnapshot(workspace_root=workspace_root)

    try:
        entries = lock_manager.list_locks_dicts() or []
    except Exception as err:
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_FAILED: Unable to enumerate locked files before terminal execution: {err}"
        ) from err

    if not entries:
        return LockedFileSnapshot(workspace_root=workspace_root)

    snapshots_root = config.orchestrator_dir / LOCK_SNAPSHOT_DIRNAME
    snap_dir = snapshots_root / f"snap_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"
    created_at = utc_now_iso()
    snap_entries: Dict[str, LockedFileSnapshotEntry] = {}
    manifest_entries: Dict[str, Dict[str, Any]] = {}

    try:
        snap_dir.mkdir(parents=True, exist_ok=True)
        resolved_snap_dir = snap_dir.resolve()

        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                raise LockedFileSnapshotError(
                    "LOCK_SNAPSHOT_FAILED: Malformed lock entry in lock manager."
                )
            rel = str(item.get("path") or "").strip().replace("\\", "/").lstrip("./")
            if not rel or "\x00" in rel:
                raise LockedFileSnapshotError(
                    f"LOCK_SNAPSHOT_FAILED: Invalid locked file path {item.get('path')!r}."
                )

            candidate = workspace_root / rel
            try:
                resolved_target = candidate.resolve()
                resolved_target.relative_to(workspace_root)
                check_no_symlink_escape(workspace_root, candidate)
            except Exception as err:
                raise LockedFileSnapshotError(
                    f"LOCK_SNAPSHOT_PATH_ESCAPE: Locked file '{rel}' escapes workspace root: {err}"
                ) from err

            if candidate.is_symlink() or resolved_target.is_symlink():
                raise LockedFileSnapshotError(
                    f"LOCK_SNAPSHOT_SYMLINK_BLOCKED: Locked file '{rel}' is a symlink; refusing snapshot."
                )
            if not resolved_target.is_file():
                raise LockedFileSnapshotError(
                    f"LOCK_SNAPSHOT_MISSING_FILE: Locked file '{rel}' is missing on disk before terminal execution."
                )

            snap_filename = f"{idx:04d}_{hashlib.sha256(rel.encode('utf-8')).hexdigest()[:16]}.blob"
            snap_file_path = resolved_snap_dir / snap_filename

            try:
                streamed_sha, size_bytes = _stream_copy_and_hash(resolved_target, snap_file_path)
            except OSError as err:
                raise LockedFileSnapshotError(
                    f"LOCK_SNAPSHOT_IO_ERROR: Failed to stream locked file '{rel}' into snapshot storage: {err}"
                ) from err

            recorded_sha = str(item.get("sha256") or "").strip().lower()
            if recorded_sha and _is_valid_sha256_hex(recorded_sha) and streamed_sha != recorded_sha:
                raise LockedFileSnapshotError(
                    f"LOCK_SNAPSHOT_INTEGRITY_MISMATCH: Locked file '{rel}' already differs from "
                    f"locks.json before terminal execution (expected {recorded_sha[:12]}, got {streamed_sha[:12]})."
                )

            owner_phase = item.get("owner_phase_id")
            owner_phase_id = int(owner_phase) if isinstance(owner_phase, int) else None
            snap_entries[rel] = LockedFileSnapshotEntry(
                rel_path=rel,
                workspace_path=resolved_target,
                snapshot_path=snap_file_path,
                snapshot_filename=snap_filename,
                expected_sha256=streamed_sha,
                size_bytes=size_bytes,
                owner_phase_id=owner_phase_id,
            )
            manifest_entries[rel] = {
                "path": rel,
                "snapshot_file": snap_filename,
                "sha256": streamed_sha,
                "size_bytes": size_bytes,
                "owner_phase_id": owner_phase_id,
            }

        manifest_path = resolved_snap_dir / LOCK_SNAPSHOT_MANIFEST_NAME
        manifest_payload = {
            "schema_version": LOCK_SNAPSHOT_SCHEMA_VERSION,
            "created_at": created_at,
            "workspace_root": str(workspace_root),
            "entry_count": len(manifest_entries),
            "entries": manifest_entries,
        }
        atomic_write_json(manifest_path, manifest_payload)
        manifest_sha = sha256_file(manifest_path)

        return LockedFileSnapshot(
            snapshot_dir=resolved_snap_dir,
            manifest_path=manifest_path,
            workspace_root=workspace_root,
            entries=snap_entries,
            manifest_sha256=manifest_sha,
            created_at=created_at,
        )
    except Exception as err:
        shutil.rmtree(snap_dir, ignore_errors=True)
        if isinstance(err, LockedFileSnapshotError):
            raise
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_FAILED: Failed to create canonical locked-file snapshot: {err}"
        ) from err


def quarantine_mutated_file(config: RuntimeConfig, target: Path, rel_posix: str) -> Optional[str]:
    if not target.is_file():
        return None
    quarantine_dir = config.orchestrator_dir / "quarantine"
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    safe_name = rel_posix.replace("/", "__").replace("\\", "__")
    stamp = int(time.time() * 1000)
    q_path = quarantine_dir / f"{stamp}_{safe_name}"
    shutil.copy2(target, q_path)
    return f".orchestrator/quarantine/{q_path.name}"


def effective_locked_file_policy(config: RuntimeConfig) -> str:
    policy = str(getattr(getattr(config, "terminal", None), "locked_file_policy", "auto_restore") or "auto_restore")
    if policy == "auto_restore" and not bool(getattr(config, "auto_restore_locked_on_terminal", True)):
        return "warn_only"
    return policy


def _restore_file_streaming_verified(
    entry: LockedFileSnapshotEntry,
    snapshot_dir: Path,
) -> None:
    """
    Stream a verified snapshot payload back to the workspace target via an atomic temp file.
    Fails closed if the snapshot file is missing, symlinked, escapes `snapshot_dir`, or fails
    exact SHA-256 and byte-size verification.
    """
    resolved_snap_dir = snapshot_dir.resolve()
    snap_path = entry.snapshot_path
    if snap_path.is_symlink() or not snap_path.is_file():
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_PAYLOAD_MISSING: Snapshot blob for '{entry.rel_path}' is missing or invalid; refusing restore."
        )
    try:
        resolved_blob = snap_path.resolve()
        resolved_blob.relative_to(resolved_snap_dir)
    except ValueError as err:
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_PAYLOAD_ESCAPE: Snapshot blob for '{entry.rel_path}' escapes snapshot directory."
        ) from err

    target = entry.workspace_path
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f"{target.name}.{uuid.uuid4().hex[:8]}.lapo_restore.tmp")
    try:
        restored_sha, restored_size = _stream_copy_and_hash(resolved_blob, tmp_path)
        if restored_sha != entry.expected_sha256 or restored_size != entry.size_bytes:
            raise LockedFileSnapshotError(
                f"LOCK_SNAPSHOT_PAYLOAD_CORRUPT: Snapshot verification failed for '{entry.rel_path}' "
                f"(expected sha256={entry.expected_sha256[:12]} size={entry.size_bytes}, "
                f"got sha256={restored_sha[:12]} size={restored_size}); refusing unverified restore."
            )
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise

    post_sha = sha256_file(target)
    if post_sha != entry.expected_sha256:
        raise LockedFileSnapshotError(
            f"LOCK_SNAPSHOT_POST_RESTORE_MISMATCH: Restored file '{entry.rel_path}' failed post-replace SHA-256 check."
        )


def verify_and_guard_locked_files(
    config: RuntimeConfig,
    events: EventBus,
    pre_snap: Union[LockedFileSnapshot, Dict[str, Tuple[Path, str, bytes]], None],
    backup_fn: Optional[Callable[[Path, str], Optional[str]]] = None,
) -> Optional[Dict[str, Any]]:
    if not pre_snap:
        return None

    violated: List[Dict[str, Any]] = []
    policy = effective_locked_file_policy(config)
    should_restore = policy in ("auto_restore", "quarantine")
    bkp_cb = backup_fn or (lambda p, r: backup_existing_file(config, p, r))

    if isinstance(pre_snap, LockedFileSnapshot):
        _validate_snapshot_manifest(pre_snap)
        assert pre_snap.snapshot_dir is not None

        for rel, entry in pre_snap.entries.items():
            path_obj = entry.workspace_path
            old_sha = entry.expected_sha256
            quarantined_path: Optional[str] = None
            rogue_backup: Optional[str] = None

            if path_obj.is_symlink() or not path_obj.is_file():
                new_sha = None
                status = "deleted"
            else:
                try:
                    new_sha = sha256_file(path_obj)
                except OSError as err:
                    raise LockedFileSnapshotError(
                        f"LOCK_VERIFY_UNREADABLE: Cannot verify locked file '{rel}' after terminal execution: {err}"
                    ) from err
                if new_sha == old_sha:
                    continue
                status = "modified"
                if policy == "quarantine":
                    quarantined_path = quarantine_mutated_file(config, path_obj, rel)
                else:
                    rogue_backup = bkp_cb(path_obj, f"terminal_violation__{rel}")

            restored = False
            if should_restore:
                if path_obj.is_symlink():
                    path_obj.unlink()
                _restore_file_streaming_verified(entry, pre_snap.snapshot_dir)
                restored = True

            violated.append(
                {
                    "path": rel,
                    "change": status,
                    "locked_sha256": old_sha,
                    "observed_sha256": new_sha,
                    "auto_restored": restored,
                    "mutated_copy_backup": rogue_backup,
                    "quarantined_path": quarantined_path,
                }
            )
    else:
        # Legacy dict fallback for callers that explicitly pass Dict[str, Tuple[Path, str, bytes]].
        for rel, (path_obj, old_sha, old_bytes) in pre_snap.items():
            quarantined_path = None
            rogue_backup = None

            if not path_obj.is_file():
                new_sha = None
                status = "deleted"
            else:
                new_sha = sha256_file(path_obj)
                if new_sha == old_sha:
                    continue
                status = "modified"
                if policy == "quarantine":
                    quarantined_path = quarantine_mutated_file(config, path_obj, rel)
                else:
                    rogue_backup = bkp_cb(path_obj, f"terminal_violation__{rel}")

            restored = False
            if should_restore:
                if hashlib.sha256(old_bytes).hexdigest() != old_sha:
                    raise LockedFileSnapshotError(
                        f"LOCK_SNAPSHOT_PAYLOAD_CORRUPT: In-memory snapshot bytes mismatch for '{rel}'."
                    )
                path_obj.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = path_obj.with_name(f"{path_obj.name}.{uuid.uuid4().hex[:8]}.lapo_restore.tmp")
                tmp_path.write_bytes(old_bytes)
                os.replace(tmp_path, path_obj)
                restored = True

            violated.append(
                {
                    "path": rel,
                    "change": status,
                    "locked_sha256": old_sha,
                    "observed_sha256": new_sha,
                    "auto_restored": restored,
                    "mutated_copy_backup": rogue_backup,
                    "quarantined_path": quarantined_path,
                }
            )

    if not violated:
        return None

    names = [v["path"] for v in violated]
    if policy == "quarantine":
        action_msg = (
            "LAPO quarantined the mutated copy under the orchestrator quarantine directory and restored "
            "the locked file(s) byte-for-byte."
        )
    elif policy == "auto_restore":
        action_msg = "LAPO automatically restored them byte-for-byte to their locked state."
    else:
        action_msg = "Policy is 'warn_only'; locked file integrity is now violated."

    events.emit(
        EventType.LOG,
        f"[LOCK GUARD / run_terminal] Command altered locked file(s): {names}. {action_msg}",
        data={"policy": policy, "violated": violated, "auto_restored": should_restore},
        level="warning",
    )
    return {
        "policy": policy,
        "locked_files_altered": violated,
        "auto_restored": should_restore,
        "warning": (
            f"LOCKED_FILE_TERMINAL_SIDE_EFFECT: Command altered locked prior-phase file(s) {names}. "
            f"{action_msg} Do NOT re-run scripts that overwrite locked deliverables."
        ),
    }