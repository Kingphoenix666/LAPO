"""
Path confinement, symlink escape checks, content safety validation, and locked-file
terminal side-effect guards (`auto_restore`, `quarantine`, `warn_only`) for `WorkspaceTools`.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from lapo.config import RuntimeConfig
from lapo.events import EventBus, EventType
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


def snapshot_locked_files(
    config: RuntimeConfig,
    workspace_root: Path,
    lock_manager: Any,
) -> Dict[str, Tuple[Path, str, bytes]]:
    snap: Dict[str, Tuple[Path, str, bytes]] = {}
    # Canonicalize the root before comparing it with each resolved locked path.
    workspace_root = Path(workspace_root).resolve()
    if not hasattr(lock_manager, "list_locks_dicts"):
        return snap
    try:
        entries = lock_manager.list_locks_dicts() or []
    except Exception:
        return snap
    for item in entries:
        rel = str(item.get("path") or "").strip().replace("\\", "/")
        if not rel:
            continue
        p = (workspace_root / rel).resolve()
        try:
            p.relative_to(workspace_root)
        except ValueError:
            continue
        if p.is_file():
            try:
                if p.stat().st_size <= config.max_file_size_bytes:
                    raw = p.read_bytes()
                    snap[rel] = (p, hashlib.sha256(raw).hexdigest(), raw)
            except Exception:
                continue
    return snap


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


def verify_and_guard_locked_files(
    config: RuntimeConfig,
    events: EventBus,
    pre_snap: Dict[str, Tuple[Path, str, bytes]],
    backup_fn: Optional[Callable[[Path, str], Optional[str]]] = None,
) -> Optional[Dict[str, Any]]:
    if not pre_snap:
        return None
    violated: List[Dict[str, Any]] = []
    policy = effective_locked_file_policy(config)
    should_restore = policy in ("auto_restore", "quarantine")
    bkp_cb = backup_fn or (lambda p, r: backup_existing_file(config, p, r))

    for rel, (path_obj, old_sha, old_bytes) in pre_snap.items():
        quarantined_path: Optional[str] = None
        rogue_backup: Optional[str] = None

        if not path_obj.is_file():
            new_sha = None
            status = "deleted"
        else:
            cur_bytes = path_obj.read_bytes()
            new_sha = hashlib.sha256(cur_bytes).hexdigest()
            if new_sha == old_sha:
                continue
            status = "modified"
            if policy == "quarantine":
                quarantined_path = quarantine_mutated_file(config, path_obj, rel)
            else:
                rogue_backup = bkp_cb(path_obj, f"terminal_violation__{rel}")

        restored = False
        if should_restore:
            path_obj.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = path_obj.with_name(f"{path_obj.name}.lapo_restore.tmp")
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