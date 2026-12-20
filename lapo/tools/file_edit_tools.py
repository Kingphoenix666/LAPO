"""
Mutating file tools & backup handlers for WorkspaceTools.
Handles safe writes, inline `<file>` extraction, single/multi patching,
appending, deletion, and backup listing/restoration while delegating path
confinement, phase-mode guards, and lock checks to the host `WorkspaceTools`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from lapo.core.verification_cache import is_test_or_mock_path
from lapo.events import EventType
from lapo.models import atomic_write_text, sha256_bytes
from lapo.tools.inline_file_writer import extract_inline_file_blocks
from lapo.tools.tool_schemas import (
    LINE_NUMBER_PREFIX_RE,
    MULTI_PATCH_MAX_ITEMS,
    SHRINK_GUARD_MAX_DROP_RATIO,
    SHRINK_GUARD_MIN_EXISTING_BYTES,
)

if TYPE_CHECKING:
    from lapo.tools.workspace_tools import WorkspaceTools


def _validate_required_str_param(
    args: Any,
    param: str,
    *,
    allow_empty: bool = False,
) -> Tuple[Optional[str], Optional[str]]:
    """Validate a required string tool parameter before executing file operations."""
    if not isinstance(args, dict) or param not in args or args.get(param) is None:
        return None, json.dumps(
            {
                "success": False,
                "error": "missing_required_parameter",
                "message": f"Missing required parameter '{param}'.",
                "parameter": param,
            },
            ensure_ascii=False,
        )
    raw_val = args.get(param)
    if not isinstance(raw_val, str):
        return None, json.dumps(
            {
                "success": False,
                "error": "invalid_parameter_type",
                "message": (
                    f"Invalid type for parameter '{param}': expected string, "
                    f"got {type(raw_val).__name__}."
                ),
                "parameter": param,
            },
            ensure_ascii=False,
        )
    if not allow_empty and not raw_val.strip():
        return None, json.dumps(
            {
                "success": False,
                "error": "invalid_parameter_value",
                "message": f"Parameter '{param}' must be a non-empty string.",
                "parameter": param,
            },
            ensure_ascii=False,
        )
    return raw_val, None
class FileEditTools:
    """Executes all mutating workspace file operations and backup management."""

    def __init__(self, host: WorkspaceTools) -> None:
        self._host = host

    def _record_committed_change(
        self,
        rel_posix: str,
        *,
        operation: str,
        new_content: Optional[str],
        previous_content: Optional[str],
        source: str,
        deleted: bool = False,
    ) -> Dict[str, Any]:
        """Record a post-commit revision in ActivityJournal (if attached) and emit FILE_COMMITTED."""
        h = self._host
        try:
            phase_id = int(h._get_active_phase_id())
        except Exception:
            phase_id = None

        content_hash = "" if (deleted or new_content is None) else sha256_bytes(str(new_content).encode("utf-8"))
        file_revision_id: Optional[str] = None
        journaled = False
        journal = getattr(h, "activity_journal", None)
        if journal is not None and hasattr(journal, "record_file_revision"):
            try:
                rec = journal.record_file_revision(
                    rel_posix,
                    operation=operation,
                    new_content=new_content,
                    previous_content=previous_content,
                    phase_id=phase_id,
                    actor_id="executor:local",
                    actor_role="executor",
                    source=source,
                    deleted=deleted,
                    emit_event=True,
                )
                file_revision_id = rec.file_revision_id
                content_hash = rec.content_hash
                journaled = True
            except Exception:
                journaled = False

        evt_data: Dict[str, Any] = {
            "path": rel_posix,
            "operation": operation,
            "source": source,
            "phase_id": phase_id,
            "content_hash": content_hash,
            "deleted": bool(deleted),
            "_journaled": journaled,
        }
        if file_revision_id:
            evt_data["file_revision_id"] = file_revision_id
        h.events.emit(
            EventType.FILE_COMMITTED,
            f"Committed {operation} on '{rel_posix}'"
            + (f" ({file_revision_id})" if file_revision_id else ""),
            data=evt_data,
            level="info",
        )
        out: Dict[str, Any] = {"content_hash": content_hash}
        if file_revision_id:
            out["file_revision_id"] = file_revision_id
        return out

    @staticmethod
    def has_line_number_prefix(snippet: str) -> bool:
        non_empty = [ln for ln in snippet.splitlines() if ln.strip()]
        if not non_empty:
            return False
        return all(bool(LINE_NUMBER_PREFIX_RE.match(ln)) for ln in non_empty)

    def perform_safe_write(
        self,
        rel_path: str,
        content: str,
        source: str,
        allow_shrink: bool = False,
        allow_full_rewrite: bool = False,
        rewrite_reason: str = "",
    ) -> Dict[str, Any]:
        h = self._host
        target, rel_posix = h._resolve_workspace_path(rel_path)
        h._enforce_phase_mode_write_policy(rel_posix, source)
        h._validate_content_safety(content)

        is_existing = target.is_file()
        is_placeholder = h._is_placeholder_file(target) if is_existing else False

        allowed, reason = h.lock_manager.check_write_permission(
            rel_posix,
            is_existing=is_existing,
            is_placeholder=is_placeholder,
        )
        if not allowed:
            raise PermissionError(reason)

        new_bytes = len(content.encode("utf-8"))
        if is_existing and not is_placeholder and h.config.large_file_rewrite_guard_enabled:
            old_bytes = target.stat().st_size
            old_lines = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
            min_b = h.config.large_file_rewrite_min_bytes
            min_l = h.config.large_file_rewrite_min_lines
            exceeds_bytes = min_b > 0 and old_bytes >= min_b
            exceeds_lines = min_l > 0 and old_lines >= min_l
            if exceeds_bytes or exceeds_lines:
                if not allow_full_rewrite:
                    raise ValueError(
                        f"LARGE_FILE_REWRITE_BLOCKED: Refused full rewrite of existing large file '{rel_posix}' "
                        f"({old_bytes} bytes / {old_lines} lines). Use multi_patch_file or patch_file for targeted "
                        f"edits, or append_file to add content at the end. If a full rewrite is genuinely "
                        f"necessary, pass allow_full_rewrite=true with a brief rewrite_reason."
                    )
                clean_reason = str(rewrite_reason or "").strip()
                if not clean_reason:
                    raise ValueError(
                        f"LARGE_FILE_REWRITE_REASON_REQUIRED: allow_full_rewrite=true was passed for existing large "
                        f"file '{rel_posix}' ({old_bytes} bytes / {old_lines} lines) without a non-empty "
                        f"'rewrite_reason'. Provide a brief, specific rewrite_reason explaining why targeted edits "
                        f"(multi_patch_file / patch_file / append_file) are not sufficient."
                    )
                h.events.emit(
                    EventType.LOG,
                    f"[LARGE-FILE REWRITE OVERRIDE] {rel_posix} ({old_bytes} B / {old_lines} lines) "
                    f"via {source} | reason: {clean_reason}",
                    data={"path": rel_posix, "source": source, "rewrite_reason": clean_reason},
                    level="warning",
                )

        if is_existing and not is_placeholder and not allow_shrink:
            old_bytes = target.stat().st_size
            min_allowed_bytes = int(old_bytes * (1.0 - SHRINK_GUARD_MAX_DROP_RATIO))
            if old_bytes >= SHRINK_GUARD_MIN_EXISTING_BYTES and new_bytes < min_allowed_bytes:
                old_lines = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
                new_lines = len(content.splitlines())
                drop_pct = round((1.0 - (new_bytes / old_bytes)) * 100.0, 1)
                raise ValueError(
                    f"SHRINK_GUARD_BLOCKED: Refused to overwrite '{rel_posix}' because content shrank by "
                    f"{drop_pct}% ({old_bytes} bytes / {old_lines} lines -> {new_bytes} bytes / {new_lines} lines). "
                    "This usually indicates accidental output truncation. Use patch_file for targeted edits, "
                    'or pass allow_shrink=true (or <file path="..." allow_shrink="true">) if this deletion is intentional.'
                )

        prev_content = (
            target.read_text(encoding="utf-8", errors="replace") if is_existing else None
        )
        backup_name = h._backup_existing_file(target, rel_posix) if (is_existing and not is_placeholder) else None
        atomic_write_text(target, content)

        h.lock_manager.mark_modified(rel_posix)
        h.lock_manager.record_read(rel_posix)
        if h._on_file_modified:
            h._on_file_modified(rel_posix)

        op_kind = "inline_write" if str(source or "").startswith("inline") else "write"
        rev_meta = self._record_committed_change(
            rel_posix,
            operation=op_kind,
            new_content=content,
            previous_content=prev_content,
            source=source,
            deleted=False,
        )

        fp = h.verification_manager.compute_worktree_fingerprint()
        result: Dict[str, Any] = {
            "status": "ok",
            "source": source,
            "path": rel_posix,
            "bytes_written": new_bytes,
            "lines_written": len(content.splitlines()),
            "backup": backup_name,
            "worktree_fingerprint": fp,
            **rev_meta,
        }
        if backup_name:
            result["restore_hint"] = f"Use restore_backup(path='{rel_posix}', backup_name='{backup_name}') to revert."
        return result

    def extract_and_write_inline_files(self, assistant_text: str) -> Tuple[List[str], List[Dict[str, str]]]:
        """Extract `<file path="...">...</file>` blocks and write them through the safe pipeline."""
        h = self._host
        if h.compaction_lock or not assistant_text:
            return [], []

        blocks = extract_inline_file_blocks(assistant_text)
        if not blocks:
            return [], []

        written: List[str] = []
        errors: List[Dict[str, str]] = []

        if h._on_busy_start:
            h._on_busy_start()
        try:
            for block in blocks:
                try:
                    res = h._perform_safe_write(
                        block.path,
                        block.content,
                        source=block.format_kind,
                        allow_shrink=block.allow_shrink,
                        allow_full_rewrite=block.allow_full_rewrite,
                        rewrite_reason=block.rewrite_reason,
                    )
                    written.append(res["path"])
                    h.events.emit(
                        EventType.INLINE_FILE_WRITTEN,
                        f"[AUTO-WRITER] Wrote {res['path']} ({res['bytes_written']} bytes)",
                        data=res,
                        level="success",
                    )
                except Exception as err:
                    err_info = {"path": block.path, "error": str(err)}
                    errors.append(err_info)
                    h.events.emit(
                        EventType.LOG,
                        f"[AUTO-WRITER BLOCKED] {block.path}: {err}",
                        data=err_info,
                        level="warning",
                    )
        finally:
            if h._on_busy_end:
                h._on_busy_end()

        return written, errors

    def handle_write_file(self, args: Dict[str, Any]) -> str:
        h = self._host
        path_arg, path_err = _validate_required_str_param(args, "path")
        if path_err is not None:
            return path_err
        content_arg, content_err = _validate_required_str_param(args, "content", allow_empty=True)
        if content_err is not None:
            return content_err
        pre_exists = False
        rel_check = ""
        try:
            t_pre, rel_check = h._resolve_workspace_path(path_arg, allow_root=False)
            pre_exists = t_pre.exists()
        except Exception:
            pass
        res = h._perform_safe_write(
            path_arg,
            content_arg,
            source="write_file",
            allow_shrink=bool(args.get("allow_shrink", False)),
            allow_full_rewrite=bool(args.get("allow_full_rewrite", False)),
            rewrite_reason=str(args.get("rewrite_reason") or "").strip(),
        )
        if not pre_exists and rel_check and is_test_or_mock_path(rel_check):
            locked_tests = [
                d.get("path")
                for d in h.lock_manager.list_locks_dicts()
                if d.get("path") and is_test_or_mock_path(str(d.get("path")))
            ]
            if locked_tests and isinstance(res, dict):
                res["test_reuse_advisory"] = (
                    f"New test/mock file '{rel_check}' created while {len(locked_tests)} locked test file(s) "
                    f"already exist (e.g. {', '.join(str(x) for x in locked_tests[:4])}). "
                    "Ensure this covers genuinely new behavior and does not duplicate existing suites."
                )
                h.events.emit(
                    EventType.LOG,
                    f"[TEST GUARD ADVISORY] {res['test_reuse_advisory']}",
                    level="warning",
                )
        return json.dumps(res, ensure_ascii=False)

    def handle_patch_file(self, args: Dict[str, Any]) -> str:
        h = self._host
        path_arg, path_err = _validate_required_str_param(args, "path")
        if path_err is not None:
            return path_err
        target, rel_posix = h._resolve_workspace_path(path_arg)
        if "replacement_snippet" not in args or args.get("replacement_snippet") is None:
            unexpected = [
                k for k in args.keys() if k not in ("path", "target_snippet", "replacement_snippet")
            ]
            hint = f" Unexpected key(s) received: {unexpected}." if unexpected else ""
            return json.dumps(
                {
                    "error": (
                        "PATCH_MISSING_REPLACEMENT: Required parameter 'replacement_snippet' is missing or null."
                        f"{hint} Refusing to patch so 'target_snippet' is not silently deleted. "
                        'Pass "replacement_snippet" explicitly (use "" only when deletion is intentional).'
                    )
                },
                ensure_ascii=False,
            )
        old_str = str(args.get("target_snippet", ""))
        new_str = str(args["replacement_snippet"])

        h._enforce_phase_mode_write_policy(rel_posix, "patch_file")
        is_existing = target.is_file()
        is_placeholder = h._is_placeholder_file(target) if is_existing else False
        allowed, reason = h.lock_manager.check_write_permission(
            rel_posix, is_existing=is_existing, is_placeholder=is_placeholder
        )
        if not allowed:
            raise PermissionError(reason)

        if new_str:
            h._validate_content_safety(new_str)

        if not is_existing or is_placeholder:
            prev_content = target.read_text(encoding="utf-8", errors="replace") if is_existing else None
            atomic_write_text(target, new_str)
            h.lock_manager.mark_modified(rel_posix)
            h.lock_manager.record_read(rel_posix)
            if h._on_file_modified:
                h._on_file_modified(rel_posix)
            rev_meta = self._record_committed_change(
                rel_posix,
                operation="patch",
                new_content=new_str,
                previous_content=prev_content,
                source="patch_file",
                deleted=False,
            )
            return json.dumps(
                {
                    "status": "created_from_patch" if not is_existing else "overwrote_placeholder",
                    "path": rel_posix,
                    "worktree_fingerprint": h.verification_manager.compute_worktree_fingerprint(),
                    **rev_meta,
                },
                ensure_ascii=False,
            )

        content = target.read_text(encoding="utf-8", errors="replace")
        if not old_str or old_str not in content:
            prefix_hint = (
                " HINT: Your target_snippet appears to include display line-number prefixes like `124 | ` "
                "from read_file. Strip the `N | ` prefix and pass only the actual file text."
                if old_str and self.has_line_number_prefix(old_str)
                else ""
            )
            return json.dumps(
                {
                    "error": (
                        f"target_snippet not found in {rel_posix} (length {len(content)} chars).{prefix_hint} "
                        f"Call read_file('{rel_posix}') first and use exact file text in target_snippet."
                    )
                },
                ensure_ascii=False,
            )

        updated = content.replace(old_str, new_str, 1)
        h._validate_content_safety(updated)
        backup_name = h._backup_existing_file(target, rel_posix)
        atomic_write_text(target, updated)
        h.lock_manager.mark_modified(rel_posix)
        if h._on_file_modified:
            h._on_file_modified(rel_posix)
        rev_meta = self._record_committed_change(
            rel_posix,
            operation="patch",
            new_content=updated,
            previous_content=content,
            source="patch_file",
            deleted=False,
        )

        return json.dumps(
            {
                "status": "patched",
                "path": rel_posix,
                "backup": backup_name,
                "worktree_fingerprint": h.verification_manager.compute_worktree_fingerprint(),
                **rev_meta,
            },
            ensure_ascii=False,
        )

    def handle_multi_patch_file(self, args: Dict[str, Any]) -> str:
        h = self._host
        path_arg, path_err = _validate_required_str_param(args, "path")
        if path_err is not None:
            return path_err
        target, rel_posix = h._resolve_workspace_path(path_arg)
        patches = args.get("patches")
        if not isinstance(patches, list) or not patches:
            return json.dumps({"error": "MULTI_PATCH_INVALID: 'patches' must be a non-empty list."}, ensure_ascii=False)
        if len(patches) > MULTI_PATCH_MAX_ITEMS:
            return json.dumps(
                {"error": f"MULTI_PATCH_TOO_LARGE: Max {MULTI_PATCH_MAX_ITEMS} patches per call (got {len(patches)})."},
                ensure_ascii=False,
            )
        h._enforce_phase_mode_write_policy(rel_posix, "multi_patch_file")
        if not target.is_file():
            return json.dumps({"error": f"File not found for multi_patch_file: {rel_posix}"}, ensure_ascii=False)
        is_placeholder = h._is_placeholder_file(target)
        allowed, reason = h.lock_manager.check_write_permission(
            rel_posix, is_existing=True, is_placeholder=is_placeholder
        )
        if not allowed:
            raise PermissionError(reason)
        raw_bytes = target.read_bytes()
        current_sha = sha256_bytes(raw_bytes)
        expected_sha = str(args.get("expected_sha256") or "").strip().lower()
        if expected_sha and expected_sha != current_sha:
            return json.dumps(
                {
                    "error": (
                        f"MULTI_PATCH_STALE_FILE: expected_sha256={expected_sha} does not match "
                        f"current file sha256={current_sha} for '{rel_posix}'. Re-read the file first."
                    ),
                    "current_sha256": current_sha,
                },
                ensure_ascii=False,
            )
        content = target.read_text(encoding="utf-8", errors="replace")
        spans: List[Tuple[int, int, str, int]] = []
        for idx, item in enumerate(patches):
            if not isinstance(item, dict):
                return json.dumps({"error": f"MULTI_PATCH_INVALID: patch[{idx}] must be an object."}, ensure_ascii=False)
            if "replacement_snippet" not in item or item.get("replacement_snippet") is None:
                return json.dumps(
                    {"error": f"MULTI_PATCH_MISSING_REPLACEMENT: patch[{idx}] missing replacement_snippet."},
                    ensure_ascii=False,
                )
            old_str = str(item.get("target_snippet", ""))
            new_str = str(item["replacement_snippet"])
            if not old_str:
                return json.dumps({"error": f"MULTI_PATCH_EMPTY_TARGET: patch[{idx}] target_snippet is empty."}, ensure_ascii=False)
            if new_str:
                h._validate_content_safety(new_str)
            first = content.find(old_str)
            if first == -1:
                prefix_hint = (
                    " HINT: Strip read_file line-number prefixes like `124 | ` from target_snippet."
                    if self.has_line_number_prefix(old_str)
                    else ""
                )
                return json.dumps(
                    {"error": f"MULTI_PATCH_TARGET_NOT_FOUND: patch[{idx}] target_snippet not found in {rel_posix}.{prefix_hint}"},
                    ensure_ascii=False,
                )
            if content.find(old_str, first + 1) != -1:
                return json.dumps(
                    {"error": f"MULTI_PATCH_AMBIGUOUS_TARGET: patch[{idx}] target_snippet matched multiple locations in {rel_posix}. Provide more surrounding context."},
                    ensure_ascii=False,
                )
            spans.append((first, first + len(old_str), new_str, idx))
        spans_sorted = sorted(spans, key=lambda x: (x[0], x[1]))
        for i in range(1, len(spans_sorted)):
            prev_s, prev_e, _, prev_idx = spans_sorted[i - 1]
            cur_s, cur_e, _, cur_idx = spans_sorted[i]
            if cur_s < prev_e:
                return json.dumps(
                    {"error": f"MULTI_PATCH_OVERLAP: patch[{prev_idx}] and patch[{cur_idx}] overlap in {rel_posix}. Aborted with no disk changes."},
                    ensure_ascii=False,
                )
        updated = content
        for start, end, new_str, _ in reversed(spans_sorted):
            updated = updated[:start] + new_str + updated[end:]
        h._validate_content_safety(updated)
        backup_name = h._backup_existing_file(target, rel_posix) if not is_placeholder else None
        atomic_write_text(target, updated)
        h.lock_manager.mark_modified(rel_posix)
        if h._on_file_modified:
            h._on_file_modified(rel_posix)
        rev_meta = self._record_committed_change(
            rel_posix,
            operation="multi_patch",
            new_content=updated,
            previous_content=content,
            source="multi_patch_file",
            deleted=False,
        )
        new_bytes = updated.encode("utf-8")
        return json.dumps(
            {
                "status": "multi_patched",
                "path": rel_posix,
                "patches_applied": len(spans_sorted),
                "bytes_written": len(new_bytes),
                "lines_written": len(updated.splitlines()),
                "sha256": sha256_bytes(new_bytes),
                "backup": backup_name,
                "worktree_fingerprint": h.verification_manager.compute_worktree_fingerprint(),
                **rev_meta,
            },
            ensure_ascii=False,
        )

    def handle_append_file(self, args: Dict[str, Any]) -> str:
        h = self._host
        path_arg, path_err = _validate_required_str_param(args, "path")
        if path_err is not None:
            return path_err
        addition, content_err = _validate_required_str_param(args, "content", allow_empty=True)
        if content_err is not None:
            return content_err
        target, rel_posix = h._resolve_workspace_path(path_arg)
        h._enforce_phase_mode_write_policy(rel_posix, "append_file")
        ensure_newline = bool(args.get("ensure_newline", True))
        h._validate_content_safety(addition)
        is_existing = target.is_file()
        is_placeholder = h._is_placeholder_file(target) if is_existing else False
        allowed, reason = h.lock_manager.check_write_permission(
            rel_posix, is_existing=is_existing, is_placeholder=is_placeholder
        )
        if not allowed:
            raise PermissionError(reason)
        if is_existing:
            existing = target.read_text(encoding="utf-8", errors="replace")
            sep = (
                "\n"
                if (
                    ensure_newline
                    and existing
                    and not existing.endswith(("\n", "\r"))
                    and addition
                    and not addition.startswith(("\n", "\r"))
                )
                else ""
            )
            updated = existing + sep + addition
        else:
            existing = None
            updated = addition
        h._validate_content_safety(updated)
        backup_name = h._backup_existing_file(target, rel_posix) if (is_existing and not is_placeholder) else None
        atomic_write_text(target, updated)
        h.lock_manager.mark_modified(rel_posix)
        h.lock_manager.record_read(rel_posix)
        if h._on_file_modified:
            h._on_file_modified(rel_posix)
        rev_meta = self._record_committed_change(
            rel_posix,
            operation="append",
            new_content=updated,
            previous_content=existing,
            source="append_file",
            deleted=False,
        )
        updated_bytes = updated.encode("utf-8")
        return json.dumps(
            {
                "status": "appended" if is_existing else "created_from_append",
                "path": rel_posix,
                "bytes_appended": len(addition.encode("utf-8")),
                "lines_appended": len(addition.splitlines()),
                "total_bytes": len(updated_bytes),
                "total_lines": len(updated.splitlines()),
                "sha256": sha256_bytes(updated_bytes),
                "backup": backup_name,
                "worktree_fingerprint": h.verification_manager.compute_worktree_fingerprint(),
                **rev_meta,
            },
            ensure_ascii=False,
        )

    def handle_delete_file(self, args: Dict[str, Any]) -> str:
        h = self._host
        path_arg, path_err = _validate_required_str_param(args, "path")
        if path_err is not None:
            return path_err
        target, rel_posix = h._resolve_workspace_path(path_arg, allow_root=False)
        if not target.exists():
            return json.dumps({"error": f"File not found: {rel_posix}"}, ensure_ascii=False)
        if target.is_dir():
            return json.dumps({"error": f"Cannot delete directory via delete_file: {rel_posix}"}, ensure_ascii=False)
        h._enforce_phase_mode_write_policy(rel_posix, "delete_file")
        allowed, reason_msg = h.lock_manager.check_delete_permission(rel_posix)
        if not allowed:
            raise PermissionError(reason_msg)
        prev_content = target.read_text(encoding="utf-8", errors="replace")
        backup_name = h._backup_existing_file(target, rel_posix)
        target.unlink()
        rev_meta = self._record_committed_change(
            rel_posix,
            operation="delete",
            new_content=None,
            previous_content=prev_content,
            source="delete_file",
            deleted=True,
        )
        return json.dumps(
            {
                "status": "deleted",
                "path": rel_posix,
                "backup": backup_name,
                "reason": str(args.get("reason", "")).strip()[:200],
                "worktree_fingerprint": h.verification_manager.compute_worktree_fingerprint(),
                **rev_meta,
            },
            ensure_ascii=False,
        )

    def handle_list_backups(self, args: Dict[str, Any]) -> str:
        h = self._host
        backups_dir = h.config.backups_dir
        if not backups_dir.is_dir():
            return json.dumps({"backups": []}, ensure_ascii=False)
        filter_suffix: Optional[str] = None
        filter_path = str(args.get("path", "") or "").strip()
        if filter_path:
            _, rel_filter = h._resolve_workspace_path(filter_path, allow_root=False)
            filter_suffix = "_" + rel_filter.replace("/", "__").replace("\\", "__")
        items: List[Dict[str, Any]] = []
        for p in sorted(backups_dir.iterdir(), key=lambda x: x.name, reverse=True):
            if not p.is_file() or (filter_suffix and not p.name.endswith(filter_suffix)):
                continue
            parts = p.name.split("_", 1)
            inferred = parts[1].replace("__", "/") if len(parts) == 2 else p.name
            items.append({"backup_name": p.name, "inferred_path": inferred, "size_bytes": p.stat().st_size})
            if len(items) >= 30:
                break
        return json.dumps({"backups": items}, ensure_ascii=False)

    def handle_restore_backup(self, args: Dict[str, Any]) -> str:
        h = self._host
        path_arg, path_err = _validate_required_str_param(args, "path")
        if path_err is not None:
            return path_err
        target, rel_posix = h._resolve_workspace_path(path_arg, allow_root=False)
        raw_backup = str(args.get("backup_name", "") or "").strip()
        if not raw_backup or Path(raw_backup).name != raw_backup or "/" in raw_backup or "\\" in raw_backup:
            raise PermissionError("Invalid backup_name.")

        backups_root = h.config.backups_dir.resolve()
        backup_candidate = backups_root / raw_backup
        backup_file = backup_candidate.resolve()
        try:
            backup_file.relative_to(backups_root)
        except ValueError:
            raise PermissionError("Backup path traversal blocked.")
        h._check_no_symlink_escape(backups_root, backup_candidate)
        if not backup_file.is_file():
            return json.dumps({"error": f"Backup not found: {raw_backup}"}, ensure_ascii=False)

        safe_name = rel_posix.replace("/", "__").replace("\\", "__")
        if not re.fullmatch(r"\d+_" + re.escape(safe_name), raw_backup):
            raise PermissionError(f"Backup '{raw_backup}' does not match target path '{rel_posix}'.")

        h._enforce_phase_mode_write_policy(rel_posix, "restore_backup")
        is_existing = target.is_file()
        is_placeholder = h._is_placeholder_file(target) if is_existing else False
        allowed, reason = h.lock_manager.check_write_permission(
            rel_posix, is_existing=is_existing, is_placeholder=is_placeholder
        )
        if not allowed:
            raise PermissionError(reason)

        restored_content = backup_file.read_text(encoding="utf-8", errors="replace")
        h._validate_content_safety(restored_content)
        prev_content = target.read_text(encoding="utf-8", errors="replace") if is_existing else None
        pre_restore_backup = (
            h._backup_existing_file(target, rel_posix) if (is_existing and not is_placeholder) else None
        )
        atomic_write_text(target, restored_content)
        h.lock_manager.mark_modified(rel_posix)
        h.lock_manager.record_read(rel_posix)
        if h._on_file_modified:
            h._on_file_modified(rel_posix)
        rev_meta = self._record_committed_change(
            rel_posix,
            operation="restore",
            new_content=restored_content,
            previous_content=prev_content,
            source="restore_backup",
            deleted=False,
        )

        return json.dumps(
            {
                "status": "restored",
                "path": rel_posix,
                "restored_from": raw_backup,
                "previous_state_backup": pre_restore_backup,
                "bytes_restored": len(restored_content.encode("utf-8")),
                "lines_restored": len(restored_content.splitlines()),
                "worktree_fingerprint": h.verification_manager.compute_worktree_fingerprint(),
                **rev_meta,
            },
            ensure_ascii=False,
        )