"""
Confined, lock-aware Workspace & read-only Skills tool executor.
Shared identically by GUI and CLI sessions.
Delegates JSON schemas to `tool_schemas.py`, confinement/lock guards to `workspace_security.py`,
read-only skills browsing/reading to `skill_manager.py`, mutating file edits & backups to
`file_edit_tools.py`, and multimodal image inspection to `vision_tools.py`.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from lapo.config import RuntimeConfig
from lapo.core.multimodal import VISION_UNKNOWN
from lapo.core.terminal_runner import TerminalApprovalCallback
from lapo.core.worktree_inspector import diff_workspace_snapshots, snapshot_workspace_files
from lapo.events import EventBus, EventType
from lapo.tools.file_edit_tools import FileEditTools
from lapo.tools.skill_manager import SkillManager
from lapo.tools.tool_schemas import (
    COMPACTION_STUB_PREFIX,
    COMPACTION_STUB_PREFIXES,
    IGNORED_DIR_NAMES,
    MUTATING_TOOLS,
    PLACEHOLDER_MARKERS,
    PLACEHOLDER_MAX_CHARS,
    PROTECTED_ROOT_NAMES,
    SHRINK_GUARD_MAX_DROP_RATIO,
    SHRINK_GUARD_MIN_EXISTING_BYTES,
    TOOLS_SCHEMA,
    is_ignored_dir_name,
    is_sensitive_file_name,
)
from lapo.tools.vision_tools import VisionTools
from lapo.tools.workspace_security import (
    LockedFileSnapshot,
    LockedFileSnapshotError,
    backup_existing_file,
    check_no_symlink_escape,
    effective_locked_file_policy,
    is_inside_snapshot_backup_root,
    is_inside_state_root,
    is_placeholder_file,
    quarantine_mutated_file,
    resolve_readonly_terminal_log,
    resolve_skills_path,
    resolve_workspace_path,
    snapshot_locked_files,
    validate_content_safety,
    verify_and_guard_locked_files,
)

__all__ = [
    "COMPACTION_STUB_PREFIX",
    "COMPACTION_STUB_PREFIXES",
    "FileEditTools",
    "IGNORED_DIR_NAMES",
    "MUTATING_TOOLS",
    "PLACEHOLDER_MARKERS",
    "PLACEHOLDER_MAX_CHARS",
    "PROTECTED_ROOT_NAMES",
    "SHRINK_GUARD_MAX_DROP_RATIO",
    "SHRINK_GUARD_MIN_EXISTING_BYTES",
    "SkillManager",
    "TOOLS_SCHEMA",
    "VisionTools",
    "WorkspaceTools",
    "is_ignored_dir_name",
    "is_sensitive_file_name",
]


class WorkspaceTools:
    """
    Executes model tool calls and inline `<file>` writes with strict security,
    backup creation, file-lock enforcement, terminal profile routing, and dependency read tracking.
    """

    def __init__(
        self,
        config: RuntimeConfig,
        lock_manager: Any,
        verification_manager: Any,
        event_bus: Optional[EventBus] = None,
        get_active_phase_id: Optional[Callable[[], int]] = None,
        get_active_verification_commands: Optional[Callable[[], List[str]]] = None,
        on_file_modified: Optional[Callable[[str], None]] = None,
        on_complete_phase: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        on_busy_start: Optional[Callable[[], None]] = None,
        on_busy_end: Optional[Callable[[], None]] = None,
        stop_event: Optional[threading.Event] = None,
        terminal_approval_callback: Optional[TerminalApprovalCallback] = None,
        get_vision_capability: Optional[Callable[[], str]] = None,
        on_visual_check_skipped: Optional[Callable[[Dict[str, Any]], None]] = None,
        get_active_modified_files: Optional[Callable[[], List[str]]] = None,
        get_is_final_phase: Optional[Callable[[], Optional[bool]]] = None,
        get_model_name: Optional[Callable[[], str]] = None,
        lookup_visual_evidence: Optional[Callable[[str, str, str], Optional[Dict[str, Any]]]] = None,
        on_image_attached: Optional[Callable[[Dict[str, Any]], None]] = None,
        get_active_phase_mode: Optional[Callable[[], str]] = None,
        get_active_report_paths: Optional[Callable[[], List[str]]] = None,
        on_audit_violation: Optional[Callable[[Dict[str, Any]], None]] = None,
        activity_journal: Optional[Any] = None,
        executor_request_manager: Optional[Any] = None,
        laya_supervisor: Optional[Any] = None,
    ) -> None:
        self.config = config
        self.workspace_root = config.workspace_dir.resolve()
        self.skills_root = config.skills_dir.resolve() if config.skills_dir else None
        self.lock_manager = lock_manager
        self.verification_manager = verification_manager
        self.events = event_bus or EventBus()
        self.activity_journal = activity_journal
        self.executor_request_manager = executor_request_manager
        self.laya_supervisor = laya_supervisor

        self._get_active_phase_id = get_active_phase_id or (lambda: 1)
        self._get_active_verification_commands = get_active_verification_commands or (lambda: [])
        self._on_file_modified = on_file_modified
        self._on_complete_phase = on_complete_phase
        self._on_busy_start = on_busy_start
        self._on_busy_end = on_busy_end
        self._stop_event = stop_event
        self._terminal_approval_callback = terminal_approval_callback
        self._get_vision_capability = get_vision_capability or (lambda: VISION_UNKNOWN)
        self._on_visual_check_skipped = on_visual_check_skipped
        self._get_active_modified_files = get_active_modified_files or (lambda: [])
        self._get_is_final_phase = get_is_final_phase or (lambda: None)
        self._get_model_name = get_model_name or (lambda: self.config.model_name)
        self._lookup_visual_evidence = lookup_visual_evidence
        self._on_image_attached = on_image_attached
        self._get_active_phase_mode = get_active_phase_mode or (lambda: "implement")
        self._get_active_report_paths = get_active_report_paths or (lambda: [])
        self._on_audit_violation = on_audit_violation

        self.compaction_lock: bool = False
        self.compaction_signal_text: str = ""
        self._pending_image_attachments: List[Dict[str, Any]] = []

        self.skill_manager = SkillManager(
            config=self.config,
            get_skills_root=lambda: self.skills_root,
        )
        self.file_edit_tools = FileEditTools(self)
        self.vision_tools = VisionTools(self)

    # ------------------------------------------------------------------
    # Delegated Security & Guard Wrappers (100% backward-compatible)
    # ------------------------------------------------------------------
    def _is_inside_snapshot_backup_root(self, resolved: Path) -> bool:
        return is_inside_snapshot_backup_root(self.config, resolved)

    def _is_inside_state_root(self, resolved: Path) -> bool:
        return is_inside_state_root(self.config, resolved)

    def _check_no_symlink_escape(self, base: Path, candidate: Path) -> None:
        check_no_symlink_escape(base, candidate)

    def _resolve_workspace_path(self, rel_path: str, allow_root: bool = False) -> Tuple[Path, str]:
        return resolve_workspace_path(self.config, self.workspace_root, rel_path, allow_root=allow_root)

    def _resolve_skills_path(self, rel_path: str, allow_root: bool = False) -> Tuple[Path, str]:
        return resolve_skills_path(self.skills_root, rel_path, allow_root=allow_root)

    def _resolve_readonly_terminal_log(self, rel_path: str) -> Optional[Tuple[Path, str]]:
        return resolve_readonly_terminal_log(self.config, self.workspace_root, rel_path)

    def _snapshot_locked_files(self) -> LockedFileSnapshot:
        return snapshot_locked_files(self.config, self.workspace_root, self.lock_manager)

    def _quarantine_mutated_file(self, target: Path, rel_posix: str) -> Optional[str]:
        return quarantine_mutated_file(self.config, target, rel_posix)

    def _effective_locked_file_policy(self) -> str:
        return effective_locked_file_policy(self.config)

    def _verify_and_guard_locked_files(
        self,
        pre_snap: Any,
    ) -> Optional[Dict[str, Any]]:
        return verify_and_guard_locked_files(
            self.config,
            self.events,
            pre_snap,
            backup_fn=self._backup_existing_file,
        )

    def _validate_content_safety(self, content: str) -> None:
        validate_content_safety(self.config, content)

    def _is_placeholder_file(self, path: Path) -> bool:
        return is_placeholder_file(path)

    def _backup_existing_file(self, target: Path, rel_posix: str) -> Optional[str]:
        return backup_existing_file(self.config, target, rel_posix)

    def _is_path_allowed_in_report_paths(self, rel_posix: str) -> bool:
        norm = rel_posix.strip().replace("\\", "/").lstrip("./")
        for rp in self._get_active_report_paths() or []:
            cand = str(rp).strip().replace("\\", "/").lstrip("./").rstrip("/")
            if not cand:
                continue
            if norm == cand or norm.startswith(cand + "/"):
                return True
        return False

    def _enforce_phase_mode_write_policy(self, rel_posix: str, op_name: str) -> None:
        mode = str(self._get_active_phase_mode() or "implement").strip().lower()
        if mode in ("audit", "verify") and not self._is_path_allowed_in_report_paths(rel_posix):
            allowed_list = self._get_active_report_paths() or []
            raise PermissionError(
                f"PHASE_MODE_READ_ONLY: Cannot {op_name} '{rel_posix}' while active phase_mode='{mode}'. "
                f"Allowed writable report_paths: {allowed_list or 'none'}."
            )

    # ------------------------------------------------------------------
    # Delegated File Edit, Vision & Skills Wrappers
    # ------------------------------------------------------------------
    @staticmethod
    def _has_line_number_prefix(snippet: str) -> bool:
        return FileEditTools.has_line_number_prefix(snippet)

    def _perform_safe_write(
        self,
        rel_path: str,
        content: str,
        source: str,
        allow_shrink: bool = False,
        allow_full_rewrite: bool = False,
        rewrite_reason: str = "",
    ) -> Dict[str, Any]:
        return self.file_edit_tools.perform_safe_write(
            rel_path,
            content,
            source,
            allow_shrink=allow_shrink,
            allow_full_rewrite=allow_full_rewrite,
            rewrite_reason=rewrite_reason,
        )

    def extract_and_write_inline_files(self, assistant_text: str) -> Tuple[List[str], List[Dict[str, str]]]:
        return self.file_edit_tools.extract_and_write_inline_files(assistant_text)

    def _handle_write_file(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_write_file(args)

    def _handle_patch_file(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_patch_file(args)

    def _handle_multi_patch_file(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_multi_patch_file(args)

    def _handle_append_file(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_append_file(args)

    def _handle_delete_file(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_delete_file(args)

    def _handle_list_backups(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_list_backups(args)

    def _handle_restore_backup(self, args: Dict[str, Any]) -> str:
        return self.file_edit_tools.handle_restore_backup(args)

    def consume_pending_image_attachments(self) -> List[Dict[str, Any]]:
        return self.vision_tools.consume_pending_image_attachments()

    def _handle_inspect_image(self, args: Dict[str, Any]) -> str:
        return self.vision_tools.handle_inspect_image(args)

    def _handle_list_skills(self, args: Dict[str, Any]) -> str:
        return self.skill_manager.list_skills(args)

    def _handle_read_skill(self, args: Dict[str, Any]) -> str:
        return self.skill_manager.read_skill(args)

    # ------------------------------------------------------------------
    # Read-Only Workspace & Execution Handlers
    # ------------------------------------------------------------------
    def _handle_list_dir(self, args: Dict[str, Any]) -> str:
        target, rel_posix = self._resolve_workspace_path(args.get("path", "."), allow_root=True)
        if not target.exists():
            return json.dumps({"error": f"Directory not found: {rel_posix}"})
        if not target.is_dir():
            return json.dumps({"error": f"Not a directory: {rel_posix}"})
        entries = []
        for p in sorted(target.iterdir()):
            is_dir = p.is_dir()
            resolved_p = p.resolve()
            if (
                (is_dir and is_ignored_dir_name(p.name))
                or (not is_dir and is_sensitive_file_name(p.name))
                or p.name == "user_request.json"
                or p.name.startswith("readed_user_request_")
                or self._is_inside_snapshot_backup_root(resolved_p)
                or self._is_inside_state_root(resolved_p)
            ):
                continue
            entries.append(f"{p.name}/" if is_dir else p.name)
        return json.dumps({"path": rel_posix, "entries": entries}, ensure_ascii=False)

    def _handle_read_file(self, args: Dict[str, Any]) -> str:
        log_target = self._resolve_readonly_terminal_log(args["path"])
        if log_target is not None:
            target, rel_posix = log_target
            is_terminal_log = True
        else:
            target, rel_posix = self._resolve_workspace_path(args["path"])
            is_terminal_log = False
        if not target.is_file():
            return json.dumps({"error": f"File not found: {rel_posix}"})
        raw_text = target.read_text(encoding="utf-8", errors="replace")
        if not is_terminal_log:
            self.lock_manager.record_read(rel_posix)

        lines = raw_text.splitlines(keepends=True)
        total_lines = len(lines)
        if total_lines == 0:
            return ""
        start_line = args.get("start_line")
        end_line = args.get("end_line")
        s_idx = max(1, int(start_line or 1)) - 1 if (start_line is not None or end_line is not None) else 0
        e_idx = min(total_lines, int(end_line)) if end_line is not None else total_lines
        if s_idx >= total_lines:
            return f"[END OF FILE: requested start_line={s_idx + 1} exceeds total_lines={total_lines}]"
        numbered_lines: List[str] = []
        for line_no, raw_ln in enumerate(lines[s_idx:e_idx], start=s_idx + 1):
            numbered_lines.append(f"{line_no} | {raw_ln}")
        out = "".join(numbered_lines)

        max_chars = self.config.max_tool_output_chars
        if len(out) > max_chars:
            kept: List[str] = []
            used = 0
            last_complete = s_idx
            for offset, ln in enumerate(numbered_lines):
                if used + len(ln) > max_chars:
                    break
                kept.append(ln)
                used += len(ln)
                last_complete = s_idx + offset + 1
            out = "".join(kept) if kept else out[:max_chars]
            out += (
                f"\n...[TRUNCATED AT {max_chars} CHARS | last_complete_line={last_complete} "
                f"| total_lines={total_lines} — use start_line/end_line]..."
            )
        return out

    def _handle_search_text(self, args: Dict[str, Any]) -> str:
        query = str(args.get("query", ""))
        if not query:
            return json.dumps({"error": "Search query cannot be empty."})
        is_regex = bool(args.get("is_regex", False))
        search_root, _ = self._resolve_workspace_path(args.get("path", "."), allow_root=True)
        if not search_root.exists():
            return json.dumps({"error": f"Search path not found: {args.get('path')}"})

        compiled = re.compile(query) if is_regex else None
        matches: List[str] = []

        def _scan_file(fpath: Path) -> bool:
            try:
                if is_sensitive_file_name(fpath.name):
                    return False
                resolved_f = fpath.resolve()
                if self._is_inside_snapshot_backup_root(resolved_f) or self._is_inside_state_root(resolved_f):
                    return False
                if fpath.stat().st_size > self.config.max_file_size_bytes:
                    return False
                rel = resolved_f.relative_to(self.workspace_root).as_posix()
                text = fpath.read_text(encoding="utf-8", errors="ignore")
                for idx, line in enumerate(text.splitlines(), 1):
                    hit = bool(compiled.search(line)) if compiled else (query in line)
                    if hit:
                        matches.append(f"{rel}:{idx}: {line.strip()[:200]}")
                        if len(matches) >= 60:
                            return True
            except Exception:
                return False
            return False

        def _looks_like_regex_query(q: str) -> bool:
            if "|" in q or ".*" in q or ".+" in q:
                return True
            if any(tok in q for tok in (r"\.", r"\d", r"\s", r"\w", r"\b")):
                return True
            if (q.startswith("^") or q.endswith("$")) and len(q) > 1:
                return True
            return False

        def _format_result(truncated_flag: bool) -> str:
            res_obj: Dict[str, Any] = {"matches": matches, "truncated": truncated_flag}
            if not is_regex and not matches and _looks_like_regex_query(query):
                res_obj["hint"] = (
                    "0 matches in literal mode. Your query contains regex syntax; "
                    "retry with is_regex=true if you intended a regular expression."
                )
            return json.dumps(res_obj, ensure_ascii=False)

        if search_root.is_file():
            return _format_result(_scan_file(search_root))

        for root_dir, dirnames, filenames in os.walk(search_root):
            root_path = Path(root_dir)
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not is_ignored_dir_name(d)
                and not self._is_inside_snapshot_backup_root((root_path / d).resolve())
                and not self._is_inside_state_root((root_path / d).resolve())
            ]
            for fname in sorted(filenames):
                if (
                    fname == "user_request.json"
                    or fname.startswith("readed_user_request_")
                    or is_sensitive_file_name(fname)
                ):
                    continue
                if _scan_file(root_path / fname):
                    return _format_result(True)

        return _format_result(False)

    def _handle_request_locked_file_edit(self, args: Dict[str, Any]) -> str:
        raw_path = str(args.get("path") or "").strip()
        if not raw_path:
            return json.dumps({"ok": False, "error": "path cannot be empty."}, ensure_ascii=False)
        reason = str(args.get("reason") or "").strip()
        if not reason:
            return json.dumps({"ok": False, "error": "reason cannot be empty."}, ensure_ascii=False)
        severity = str(args.get("severity") or "bug").strip().lower()
        proposed_change = str(args.get("proposed_change") or "").strip()
        target, rel_posix = self._resolve_workspace_path(raw_path)
        if not target.is_file():
            return json.dumps(
                {"ok": False, "error": f"File not found in workspace: {rel_posix}"},
                ensure_ascii=False,
            )
        if not self.lock_manager.is_locked(rel_posix):
            return json.dumps(
                {
                    "ok": True,
                    "status": "already_unlocked",
                    "path": rel_posix,
                    "note": (
                        f"'{rel_posix}' is not currently locked (or is already unlocked in the Repair Queue). "
                        f"Call read_file('{rel_posix}') and apply your edit directly."
                    ),
                },
                ensure_ascii=False,
            )
        mgr = self.executor_request_manager
        if mgr is None:
            from lapo.core.executor_request_manager import ExecutorRequestManager

            mgr = ExecutorRequestManager(self.config, event_bus=self.events)
            self.executor_request_manager = mgr
        owner_phase_id: Optional[int] = None
        for entry in self.lock_manager.list_locks_dicts():
            if entry.get("path") == rel_posix:
                owner_phase_id = entry.get("owner_phase_id")
                break
        req, auto_rejected = mgr.submit_request(
            rel_posix,
            reason=reason,
            severity=severity,
            proposed_change=proposed_change,
            phase_id=int(self._get_active_phase_id()),
            owner_phase_id=owner_phase_id,
            laya_supervisor=self.laya_supervisor,
            policy=getattr(self.config, "executor_request_policy", "manual_approval"),
        )
        note = (
            "Request was automatically rejected as ignorable/cosmetic under the workspace policy; "
            "do NOT modify this locked file and continue with non-locked work."
            if auto_rejected
            else (
                "Request recorded in the 'Executor Requests' tab for the operator / MCP admin to review "
                "alongside Laya's triage verdict. Wait for approval (a Live Request will notify you once unlocked) "
                "or continue with unlocked files in the meantime."
            )
        )
        return json.dumps(
            {
                "ok": True,
                "status": req.status,
                "request_id": req.request_id,
                "path": req.path,
                "owner_phase_id": req.owner_phase_id,
                "severity": req.severity,
                "laya_triage": req.laya_triage,
                "auto_rejected": auto_rejected,
                "note": note,
            },
            indent=2,
            ensure_ascii=False,
        )

    def _handle_run_terminal(self, args: Dict[str, Any]) -> str:
        cmd_str = str(args.get("command", "")).strip()
        allowlist = list(self.config.allowed_commands) + list(self._get_active_verification_commands())
        pre_lock_snap = self._snapshot_locked_files()
        try:
            active_mode = str(self._get_active_phase_mode() or "implement").strip().lower()
            pre_ws_snap = snapshot_workspace_files(self.workspace_root) if active_mode in ("audit", "verify") else None
            if hasattr(self.verification_manager, "run_terminal_command"):
                res = self.verification_manager.run_terminal_command(
                    cmd_str,
                    allowlist,
                    phase_id=self._get_active_phase_id(),
                    stop_event=self._stop_event,
                    approval_callback=self._terminal_approval_callback,
                )
            else:
                res = self.verification_manager.run_single_allowed_command(cmd_str, allowlist)
            lock_guard_report = self._verify_and_guard_locked_files(pre_lock_snap)
        finally:
            if isinstance(pre_lock_snap, LockedFileSnapshot):
                pre_lock_snap.cleanup()
        payload = res.to_dict()
        term_meta = getattr(res, "_terminal_meta", None)
        if isinstance(term_meta, dict):
            payload["terminal_meta"] = term_meta
        full_log_path = getattr(res, "_full_output_path", None)
        if full_log_path:
            payload["stdout_truncated"] = bool(getattr(res, "_stdout_truncated", False))
            payload["stderr_truncated"] = bool(getattr(res, "_stderr_truncated", False))
            payload["full_output_path"] = full_log_path
            payload["read_hint"] = (
                f"Output was truncated to the last 4000 chars. Use "
                f"read_file(path='{full_log_path}', start_line=1, end_line=200) to inspect full output."
            )
        if lock_guard_report is not None:
            payload["locked_file_guard"] = lock_guard_report
        if pre_ws_snap is not None:
            post_ws_snap = snapshot_workspace_files(self.workspace_root)
            diff = diff_workspace_snapshots(pre_ws_snap, post_ws_snap)
            changed_all = diff["created"] + diff["modified"] + diff["deleted"]
            unauthorized = [p for p in changed_all if not self._is_path_allowed_in_report_paths(p)]
            if unauthorized:
                violation = {
                    "phase_mode": active_mode,
                    "command": cmd_str,
                    "unauthorized_files": unauthorized,
                    "diff": diff,
                }
                payload["phase_mode_violation"] = violation
                self.events.emit(
                    EventType.LOG,
                    f"[PHASE MODE VIOLATION] Terminal command modified unauthorized file(s) in {active_mode} mode: {unauthorized}",
                    data=violation,
                    level="error",
                )
                if self._on_audit_violation is not None:
                    self._on_audit_violation(violation)
        return json.dumps(payload, indent=2, ensure_ascii=False)

    # ------------------------------------------------------------------
    # Main Tool Dispatcher
    # ------------------------------------------------------------------
    def execute(self, name: str, args: Dict[str, Any]) -> str:
        if self.compaction_lock:
            payload = json.dumps(
                {
                    "error": (
                        "COMPACTION_LOCK_ACTIVE: Context threshold reached. "
                        "Tools are locked until you emit the raw JSON continuation report."
                    )
                },
                ensure_ascii=False,
            )
            return payload + (f"\n{self.compaction_signal_text}" if self.compaction_signal_text else "")

        track_busy = name in MUTATING_TOOLS
        if track_busy and self._on_busy_start:
            self._on_busy_start()

        try:
            if name == "list_dir":
                return self._handle_list_dir(args)
            if name == "read_file":
                return self._handle_read_file(args)
            if name == "search_text":
                return self._handle_search_text(args)
            if name == "write_file":
                return self._handle_write_file(args)
            if name == "patch_file":
                return self._handle_patch_file(args)
            if name == "multi_patch_file":
                return self._handle_multi_patch_file(args)
            if name == "append_file":
                return self._handle_append_file(args)
            if name == "delete_file":
                return self._handle_delete_file(args)
            if name == "list_backups":
                return self._handle_list_backups(args)
            if name == "restore_backup":
                return self._handle_restore_backup(args)
            if name == "list_skills":
                return self._handle_list_skills(args)
            if name == "read_skill":
                return self._handle_read_skill(args)
            if name == "inspect_image":
                return self._handle_inspect_image(args)
            if name == "lock_file":
                target, rel_posix = self._resolve_workspace_path(args["path"])
                if not target.is_file():
                    return json.dumps({"error": f"Cannot register lock candidate; file does not exist: {rel_posix}"})
                phase_id = self._get_active_phase_id()
                self.lock_manager.register_lock_candidate(rel_posix, phase_id)
                return json.dumps(
                    {
                        "status": "lock_candidate_registered",
                        "path": rel_posix,
                        "owner_phase_id": phase_id,
                        "note": "File will be locked atomically once phase verification passes.",
                    },
                    ensure_ascii=False,
                )
            if name == "request_locked_file_edit":
                return self._handle_request_locked_file_edit(args)
            if name == "run_checks":
                suite = self.verification_manager.run_phase_checks(
                    self._get_active_phase_id(),
                    self._get_active_verification_commands(),
                    modified_files=self._get_active_modified_files(),
                    is_final_phase=self._get_is_final_phase(),
                    use_cache=not bool(args.get("force_rerun", False)),
                )
                return json.dumps(suite.to_dict(), indent=2, ensure_ascii=False)
            if name == "run_terminal":
                return self._handle_run_terminal(args)
            if name == "complete_phase":
                if self._on_complete_phase is None:
                    return json.dumps({"error": "Phase completion handler is not attached."})
                return json.dumps(self._on_complete_phase(args), indent=2, ensure_ascii=False)
            return json.dumps({"error": f"Unknown tool: '{name}'"})
        except Exception as err:
            return json.dumps({"error": str(err)}, ensure_ascii=False)
        finally:
            if track_busy and self._on_busy_end:
                self._on_busy_end()