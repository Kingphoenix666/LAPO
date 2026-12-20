"""
Single-turn execution handlers for `ProjectOrchestrator`:
watchdog interruption recovery, native/text tool-call execution, inline-only turns,
and post-flight token savings accounting.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import time

from lapo.core.multimodal import compact_viewed_image_messages
from lapo.core.orchestrator_guards import is_terminal_log_read_path
from lapo.events import EventType


_SUBSTANTIVE_WORK_TOOLS = (
    "write_file",
    "patch_file",
    "multi_patch_file",
    "append_file",
    "restore_backup",
    "run_checks",
    "run_terminal",
    "complete_phase",
)


def _resolve_read_probe_sha256(orch: Any, rel_path: str, tool_output: str) -> Optional[str]:
    """Return current SHA-256 of a read_file target so file edits invalidate duplicate-probe detection."""
    try:
        parsed = json.loads(tool_output)
        if isinstance(parsed, dict) and parsed.get("sha256"):
            return str(parsed["sha256"])
    except Exception:
        pass
    try:
        tools = getattr(orch, "tools", None)
        if tools is not None and hasattr(tools, "_resolve_workspace_path"):
            target, _ = tools._resolve_workspace_path(rel_path)
            if target.is_file():
                return hashlib.sha256(target.read_bytes()).hexdigest()
    except Exception:
        pass
    try:
        ws = getattr(getattr(orch, "config", None), "workspace_dir", None)
        if ws is not None:
            candidate = Path(ws) / rel_path
            if candidate.is_file():
                return hashlib.sha256(candidate.read_bytes()).hexdigest()
    except Exception:
        pass
    return None


def handle_watchdog_interruption(
    orch: Any,
    *,
    reasoning_str: str,
    est_tokens: int,
    consecutive_watchdog_hits: int,
) -> int:
    hits = consecutive_watchdog_hits + 1
    orch.usage_ledger.record_watchdog_trigger()
    stripped_r = len(reasoning_str)
    if stripped_r > 0:
        orch.usage_ledger.record_history_compaction_savings(stripped_r)
    orch.context_manager.last_engine_tokens = est_tokens
    orch._messages.append(
        {
            "role": "assistant",
            "content": "[Thought watchdog interrupted overlong reasoning before any output or tool call.]",
        }
    )
    urgency = f"CRITICAL (watchdog #{hits}): " if hits >= 2 else ""
    orch._messages.append(
        {
            "role": "user",
            "content": (
                f"[ORCHESTRATOR WATCHDOG] {urgency}Your previous turn spent {stripped_r:,} chars "
                "in reasoning without producing output or a tool call. Do NOT draft full code "
                "inside <think>. Keep reasoning to a brief 5-line outline and immediately emit "
                'the file via <file path="relative/path.ext">...</file> or call a tool now.'
            ),
        }
    )
    orch.recovery_manager.save_journal(orch._messages)
    return hits


def handle_tool_turn(
    orch: Any,
    *,
    native_tool_calls: List[Dict[str, Any]],
    text_tool_calls: List[Any],
    inline_written: List[str],
    inline_errors: List[Dict[str, str]],
    wrote_or_tested: bool,
    consecutive_json_errors: int,
    file_edit_streak: Dict[str, int],
    read_probe_streak: int,
    checks_passed_idle: bool,
) -> Tuple[bool, int, int, bool]:
    _, _img_chars = compact_viewed_image_messages(orch._messages)
    if _img_chars > 0:
        orch.usage_ledger.record_history_compaction_savings(_img_chars)
    is_native = bool(native_tool_calls)
    calls = native_tool_calls if is_native else text_tool_calls
    if not is_native:
        consecutive_json_errors = 0
    orch.usage_ledger.record_tool_calls(len(calls))

    turn_edited_paths: List[str] = list(inline_written) + [e.get("path", "") for e in inline_errors if e.get("path")]
    turn_tool_names: List[str] = []
    terminal_log_reads = 0
    ran_checks = False
    substantive_delete = False
    checks_passed = False
    ran_terminal = False
    probe_keys_this_turn: List[Tuple[Any, ...]] = []
    text_results: List[str] = []
    write_outcomes: Dict[str, str] = {}
    orch._last_turn_write_outcomes = write_outcomes

    for tc in calls:
        fn_name = ((tc.get("function") or {}).get("name") or "") if is_native else tc.name
        turn_tool_names.append(fn_name)
        if fn_name in _SUBSTANTIVE_WORK_TOOLS:
            wrote_or_tested = True

        fn_args: Any = None
        if is_native:
            raw_args = (tc.get("function") or {}).get("arguments") or "{}"
            try:
                if isinstance(raw_args, dict):
                    fn_args = dict(raw_args)
                    raw_args = json.dumps(fn_args, ensure_ascii=False)
                elif raw_args is None or (isinstance(raw_args, str) and not raw_args.strip()):
                    fn_args = {}
                    raw_args = "{}"
                else:
                    fn_args = json.loads(raw_args, strict=False)
                    if not isinstance(fn_args, dict):
                        raise json.JSONDecodeError("Tool arguments must decode to a JSON object", str(raw_args), 0)
                consecutive_json_errors = 0
                orch.events.emit(
                    EventType.TOOL_CALL,
                    f"[TOOL] {fn_name}({json.dumps(fn_args, ensure_ascii=False)[:140]})",
                    data={"name": fn_name, "arguments": fn_args},
                )
                tool_output = orch.tools.execute(fn_name, fn_args)
            except json.JSONDecodeError as je:
                consecutive_json_errors += 1
                recovery_msg = orch._build_truncated_json_recovery_message(
                    fn_name, je, len(raw_args), consecutive_json_errors
                )
                orch.events.emit(
                    EventType.LOG,
                    f"[TOOL RECOVERY] Truncated JSON in `{fn_name}` "
                    f"(received {len(raw_args)} chars; streak={consecutive_json_errors}; {je}).",
                    level="warning",
                )
                tool_output = json.dumps({"error": recovery_msg}, ensure_ascii=False)
            orch.events.emit(
                EventType.TOOL_RESULT,
                f"[TOOL RESULT] {fn_name}: {tool_output[:240]}",
                data={"name": fn_name, "output_preview": tool_output[:500]},
            )
            tc_call_id = tc.get("id") or f"call_{int(time.time())}"
            if fn_name == "write_file":
                w_outcome = "SUCCESS"
                try:
                    parsed_out = json.loads(tool_output)
                    if isinstance(parsed_out, dict) and parsed_out.get("error"):
                        err_txt = str(parsed_out.get("error"))
                        w_outcome = "BLOCKED" if "COMPACTION_STUB_BLOCKED" in err_txt else "FAILED"
                except Exception:
                    pass
                write_outcomes[str(tc_call_id)] = w_outcome
                if isinstance(fn_args, dict):
                    w_path_norm = str(fn_args.get("path") or "").strip().replace("\\", "/")
                    while w_path_norm.startswith("./"):
                        w_path_norm = w_path_norm[2:]
                    if w_path_norm:
                        write_outcomes[w_path_norm] = w_outcome
            orch._messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_call_id,
                    "name": fn_name,
                    "content": tool_output,
                }
            )
        else:
            fn_args = tc.arguments
            orch.events.emit(
                EventType.TOOL_CALL,
                f"[TEXT-TOOL] {fn_name}({json.dumps(fn_args, ensure_ascii=False)[:140]})",
                data={"name": fn_name, "arguments": fn_args},
            )
            tool_output = orch.tools.execute(fn_name, fn_args)
            text_results.append(f'<tool_result name="{fn_name}">\n{tool_output}\n</tool_result>')

        if isinstance(fn_args, dict):
            if fn_name == "read_file":
                r_path = str(fn_args.get("path") or "").strip()
                if is_terminal_log_read_path(r_path):
                    terminal_log_reads += 1
                else:
                    file_sha = _resolve_read_probe_sha256(orch, r_path, tool_output)
                    probe_keys_this_turn.append(
                        ("read_file", r_path, fn_args.get("start_line"), fn_args.get("end_line"), file_sha)
                    )
            elif fn_name == "search_text":
                probe_keys_this_turn.append(("search_text", str(fn_args.get("path") or "."), str(fn_args.get("query") or "")))
            elif fn_name == "run_terminal":
                ran_terminal = True
            if fn_name in ("write_file", "patch_file", "multi_patch_file", "append_file", "restore_backup"):
                p_arg = str(fn_args.get("path") or "").strip()
                if p_arg:
                    turn_edited_paths.append(p_arg)
            elif fn_name == "delete_file":
                p_arg = str(fn_args.get("path") or "").strip()
                if orch._is_substantive_path(p_arg):
                    substantive_delete = True
            elif fn_name == "run_checks":
                ran_checks = True
                try:
                    chk_obj = json.loads(tool_output)
                    if isinstance(chk_obj, dict) and chk_obj.get("status") in ("passed", "auto_verified"):
                        checks_passed = True
                        orch._last_passed_checks_fp = chk_obj.get("worktree_fingerprint")
                    else:
                        orch._last_passed_checks_fp = None
                except Exception:
                    pass

        if orch._phase_transitioned_this_turn:
            break

    pending_images = (
        orch.tools.consume_pending_image_attachments()
        if hasattr(orch.tools, "consume_pending_image_attachments")
        else []
    )
    if orch._project_finished or orch._phase_transitioned_this_turn:
        return wrote_or_tested, consecutive_json_errors, read_probe_streak, checks_passed_idle

    if checks_passed:
        file_edit_streak.clear()

    active_phase = orch.phase_manager.get_active_phase()
    phase_mode = str(getattr(active_phase, "phase_mode", "implement") or "implement").strip().lower()
    report_paths = list(getattr(active_phase, "report_paths", []) or [])
    thrash_warning = orch._record_edit_and_check_thrashing(
        file_edit_streak,
        turn_edited_paths,
        exempt_paths=report_paths if phase_mode == "audit" else None,
    )
    substantive_edit = substantive_delete or any(orch._is_substantive_path(p) for p in turn_edited_paths)
    if substantive_edit:
        orch._last_passed_checks_fp = None
        checks_passed = False
        checks_passed_idle = False
    elif ran_terminal and getattr(orch, "_last_passed_checks_fp", None):
        cur_fp = orch.verification_manager.compute_worktree_fingerprint()
        if cur_fp != orch._last_passed_checks_fp:
            orch._last_passed_checks_fp = None
            checks_passed = False
            checks_passed_idle = False

    if checks_passed:
        file_edit_streak.clear()
    is_duplicate_probe = False
    if phase_mode == "audit" and probe_keys_this_turn:
        seen = getattr(orch, "_audit_seen_probes", None)
        if seen is None:
            seen = set()
            orch._audit_seen_probes = seen
        orch._audit_total_probes = int(getattr(orch, '_audit_total_probes', 0)) + 1
        is_duplicate_probe = all(k in seen for k in probe_keys_this_turn)
        seen.update(probe_keys_this_turn)
    exempt_terminal_log_read = (len(turn_tool_names) > 0 and terminal_log_reads == len(turn_tool_names))
    read_probe_streak, checks_passed_idle, stall_warning = orch._update_read_probe_stall(
        read_probe_streak=read_probe_streak,
        checks_passed_idle=checks_passed_idle,
        substantive_edit=substantive_edit,
        ran_checks=ran_checks,
        checks_passed=checks_passed,
        tool_names=turn_tool_names,
        exempt_terminal_log_read=exempt_terminal_log_read,
        phase_mode=phase_mode,
        is_duplicate_probe=is_duplicate_probe,
        audit_total_probes=int(getattr(orch, '_audit_total_probes', 0)),
    )

    def _build_vision_parts(base_text: str) -> List[Dict[str, Any]]:
        header_lines: List[str] = []
        if base_text:
            header_lines.append(base_text)
        for idx, img in enumerate(pending_images, 1):
            dim = f" ({img['width']}x{img['height']})" if img.get("width") and img.get("height") else ""
            q_note = f" | Focus: {img['question']}" if img.get("question") else ""
            header_lines.append(f"[VISION IMAGE {idx}] {img['source']}:{img['path']}{dim}{q_note}")
        parts: List[Dict[str, Any]] = [{"type": "text", "text": "\n".join(header_lines)}]
        for img in pending_images:
            parts.append({"type": "image_url", "image_url": {"url": img["data_url"]}})
        return parts
    if is_native:
        if inline_written or inline_errors or thrash_warning or stall_warning or pending_images:
            feedback_lines: List[str] = []
            if inline_written:
                feedback_lines.append(f"[AUTO-WRITER] Wrote inline files: {inline_written}")
            if inline_errors:
                feedback_lines.append(f"[AUTO-WRITER ERRORS] {json.dumps(inline_errors, ensure_ascii=False)}")
            if thrash_warning:
                feedback_lines.append(thrash_warning)
            if stall_warning:
                feedback_lines.append(stall_warning)
            base_txt = "\n".join(feedback_lines)
            if pending_images:
                orch._messages.append({"role": "user", "content": _build_vision_parts(base_txt)})
            else:
                orch._messages.append({"role": "user", "content": base_txt})
    else:
        if thrash_warning:
            text_results.append(thrash_warning)
        if stall_warning:
            text_results.append(stall_warning)
        base_txt = "\n\n".join(text_results)
        if pending_images:
            orch._messages.append({"role": "user", "content": _build_vision_parts(base_txt)})
        else:
            orch._messages.append({"role": "user", "content": base_txt})

    return wrote_or_tested, consecutive_json_errors, read_probe_streak, checks_passed_idle


def handle_non_tool_turn(
    orch: Any,
    *,
    inline_written: List[str],
    inline_errors: List[Dict[str, str]],
    file_edit_streak: Dict[str, int],
    read_probe_streak: int,
    checks_passed_idle: bool,
) -> Tuple[int, bool]:
    _, _img_chars = compact_viewed_image_messages(orch._messages)
    if _img_chars > 0:
        orch.usage_ledger.record_history_compaction_savings(_img_chars)
    active_phase = orch.phase_manager.get_active_phase()
    if not inline_written and not inline_errors:
        orch._messages.append(
            {
                "role": "user",
                "content": (
                    f"Continue working on active Phase {active_phase.id} ('{active_phase.name}'). "
                    'Use workspace tools or `<file path="...">...</file>` blocks, and call '
                    "`complete_phase` once this phase is complete and verified."
                ),
            }
        )
        return read_probe_streak, checks_passed_idle

    parts: List[str] = []
    if inline_written:
        parts.append(f"[AUTO-WRITER] Successfully wrote {inline_written} atomically to disk.")
    if inline_errors:
        parts.append(f"[AUTO-WRITER BLOCKED] {json.dumps(inline_errors, ensure_ascii=False)}")
    inline_paths = list(inline_written) + [e.get("path", "") for e in inline_errors if e.get("path")]
    inline_checks_passed = False
    if inline_written:
        suite = orch.verification_manager.run_phase_checks(
            active_phase.id,
            active_phase.verification_commands,
            modified_files=active_phase.created_or_modified_files,
        )
        if any(orch._is_substantive_path(p) for p in inline_written):
            read_probe_streak = 0
            checks_passed_idle = False
        if suite.status in ("passed", "auto_verified"):
            inline_checks_passed = True
            checks_passed_idle = True
            orch._last_passed_checks_fp = suite.worktree_fingerprint
            file_edit_streak.clear()
        else:
            orch._last_passed_checks_fp = None
        parts.append(
            f"[AUTO-CHECKS Phase {active_phase.id}] status={suite.status}\n"
            f"{json.dumps(suite.to_dict(), indent=2, ensure_ascii=False)}"
        )
    if not inline_checks_passed:
        thrash_warning = orch._record_edit_and_check_thrashing(file_edit_streak, inline_paths)
        if thrash_warning:
            parts.append(thrash_warning)
    parts.append(
        f"Continue Phase {active_phase.id} ('{active_phase.name}') or call `complete_phase` when finished."
    )
    orch._messages.append({"role": "user", "content": "\n\n".join(parts)})
    return read_probe_streak, checks_passed_idle


def compute_effective_post_tokens(
    orch: Any,
    *,
    result: Any,
    est_tokens: int,
    post_tokens: int,
    chars_stripped: int,
) -> int:
    if chars_stripped <= 0:
        return post_tokens
    turn_comp_tok = int(
        (result.usage or {}).get("completion_tokens")
        or (result.timings or {}).get("predicted_n")
        or 0
    )
    est_saved = int(chars_stripped / 3.5)
    if turn_comp_tok > 0:
        est_saved = min(est_saved, max(0, turn_comp_tok - 64))
    effective = max(est_tokens, post_tokens - est_saved)
    orch.context_manager.last_engine_tokens = effective
    return effective