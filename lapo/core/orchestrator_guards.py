"""
History hygiene, truncated tool-JSON recovery, Anti-Thrashing Guard, and Read/Probe
Stall Guard helpers used by `ProjectOrchestrator`.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from lapo.events import EventBus, EventType


ANTI_THRASHING_EXEMPT_PREFIXES: Tuple[str, ...] = (".lapo-command/",)
DEFAULT_WRITE_COMPACTION_MIN_CHARS: int = 4000


def is_substantive_path(
    raw_p: str,
    exempt_prefixes: Tuple[str, ...] = ANTI_THRASHING_EXEMPT_PREFIXES,
) -> bool:
    p = (raw_p or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if not p:
        return False
    return not any(p == pref.rstrip("/") or p.startswith(pref) for pref in exempt_prefixes)
def is_terminal_log_read_path(raw_path: str) -> bool:
    """Return True when `read_file` targets a truncated terminal output log under `.orchestrator/logs/`."""
    p = (raw_path or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.startswith(".orchestrator/logs/")
def extract_compact_symbol_summary(
    content: str,
    path_lbl: str = "",
    max_chars: int = 260,
) -> str:
    """Extract a compact list of top-level exported symbols to preserve API recall after history compaction."""
    if not content:
        return ""
    symbols: List[str] = []
    seen: set[str] = set()
    def _add(item: str) -> None:
        item = item.strip()
        if item and item not in seen:
            seen.add(item)
            symbols.append(item)
    lower_path = (path_lbl or "").lower()
    parsed_python = False
    if lower_path.endswith(".py") or (not lower_path and ("def " in content or "class " in content)):
        try:
            tree = ast.parse(content)
            parsed_python = True
            all_exports: List[str] = []
            for node in tree.body:
                if isinstance(node, ast.ClassDef):
                    _add(f"class {node.name}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _add(f"def {node.name}")
                elif isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            if tgt.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple)):
                                for elt in node.value.elts:
                                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                        all_exports.append(elt.value)
                            elif tgt.id.isupper() and len(tgt.id) >= 2 and not tgt.id.startswith("_"):
                                _add(tgt.id)
                elif isinstance(node, ast.AnnAssign):
                    if (
                        isinstance(node.target, ast.Name)
                        and node.target.id.isupper()
                        and len(node.target.id) >= 2
                        and not node.target.id.startswith("_")
                    ):
                        _add(node.target.id)
            if all_exports:
                exports_str = ", ".join(all_exports[:16])
                if len(all_exports) > 16:
                    exports_str += ", ..."
                symbols.insert(0, f"__all__=[{exports_str}]")
        except SyntaxError:
            parsed_python = False
    if not parsed_python:
        pattern = re.compile(
            r"^(?:export\s+(?:default\s+)?)?(?:async\s+)?"
            r"(?:(class|interface|type|enum|function|func|def)\s+([A-Za-z_][A-Za-z0-9_]*)"
            r"|const\s+([A-Z][A-Z0-9_]{1,})\b)",
            re.MULTILINE,
        )
        for m in pattern.finditer(content):
            if m.group(1) and m.group(2):
                _add(f"{m.group(1)} {m.group(2)}")
            elif m.group(3):
                _add(m.group(3))
    if not symbols:
        return ""
    joined = ", ".join(symbols)
    if len(joined) > max_chars:
        joined = joined[: max_chars - 3].rstrip(", ") + "..."
    return joined


def build_truncated_json_recovery_message(
    fn_name: str,
    err: Exception,
    raw_len: int,
    streak: int,
) -> str:
    prefix = ""
    if streak >= 2:
        prefix = (
            f"CRITICAL ANTI-LOOP WARNING (consecutive truncated JSON #{streak}): "
            f"STOP sending oversized JSON payloads to `{fn_name}`. "
        )

    if fn_name == "patch_file":
        return (
            f"{prefix}Truncated JSON arguments in `patch_file` (received {raw_len} chars; {err}). "
            "Keep `target_snippet` and `replacement_snippet` short and focused (5 to 15 lines max per call), "
            'and split multiple edits across small patch calls. If you need to rewrite a large file, emit '
            '<file path="relative/path.ext">...complete file...</file> directly in plain assistant text instead.'
        )

    if fn_name == "write_file":
        return (
            f"{prefix}Truncated JSON arguments in `write_file` (received {raw_len} chars; {err}). "
            'Do NOT stuff large source files into JSON tool arguments. Output the complete file directly '
            'in your plain assistant text using <file path="relative/path.ext">...</file>.'
        )

    return (
        f"{prefix}Truncated JSON arguments in `{fn_name}` (received {raw_len} chars; {err}). "
        'Keep JSON tool arguments concise and valid, or use <file path="relative/path.ext">...</file> '
        "in plain assistant text for file writes."
    )


def _norm_rel_path(raw_p: str) -> str:
    p = (raw_p or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _build_write_file_compaction_receipt(
    *,
    c_body: str,
    path_lbl: str,
    write_status: str = "PENDING",
) -> str:
    sym_summary = extract_compact_symbol_summary(c_body, path_lbl=path_lbl)
    sym_part = f" Top-level symbols: {sym_summary}." if sym_summary else ""
    c_sha = hashlib.sha256(c_body.encode("utf-8", errors="replace")).hexdigest()[:16]
    norm_status = str(write_status or "PENDING").strip().upper()
    if norm_status == "SUCCESS":
        status_clause = (
            "WRITE STATUS: SUCCESS (confirmed by tool_result; "
            "write success alone is NOT project verification)"
        )
        guidance = "Do NOT re-read solely to prove the write succeeded."
    elif norm_status in ("FAILED", "BLOCKED"):
        status_clause = (
            f"WRITE STATUS: {norm_status} (write did NOT succeed; inspect tool_result error; "
            "write success alone is NOT project verification)"
        )
        guidance = "Regenerate the complete real file content when retrying."
    else:
        status_clause = (
            "WRITE STATUS: PENDING (check following tool_result for actual write outcome; "
            "write success alone is NOT project verification)"
        )
        guidance = (
            "Do NOT assume the write succeeded if tool_result reported an error; "
            "do NOT re-read solely to prove the write succeeded when tool_result reports ok."
        )
    return (
        f"[compacted from history: ORCHESTRATOR COMPACTED (NOT FILE CONTENT) — "
        f"{status_clause} | "
        f"Full {len(c_body)}-char ({c_body.count(chr(10)) + 1}-line, sha256={c_sha}) payload for '{path_lbl}' "
        f"was submitted to write_file; only this chat-history copy was shortened to save context tokens.{sym_part} "
        f"{guidance} "
        f"NEVER copy, echo, or imitate this placeholder text in write_file/patch_file tool calls.]"
    )


def compact_assistant_tool_writes_in_place(
    history_msg: Dict[str, Any],
    *,
    tool_write_outcomes: Optional[Dict[str, str]] = None,
    write_compaction_min_chars: int = DEFAULT_WRITE_COMPACTION_MIN_CHARS,
) -> int:
    """
    Compact oversized native `write_file` arguments in an already-appended assistant
    history message AFTER tool execution completes, stamping the real write outcome
    (SUCCESS / FAILED / BLOCKED) instead of compacting before dispatch.
    """
    if not isinstance(history_msg, dict) or not history_msg.get("tool_calls"):
        return 0
    outcomes = tool_write_outcomes or {}
    min_write_chars = max(0, int(write_compaction_min_chars))
    chars_stripped = 0
    for tc in history_msg["tool_calls"]:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        if str(fn.get("name") or "") != "write_file":
            continue
        raw_args = fn.get("arguments")
        if isinstance(raw_args, dict):
            parsed_args = raw_args
            raw_args_str = json.dumps(raw_args, ensure_ascii=False)
        else:
            raw_args_str = str(raw_args or "{}")
            try:
                parsed_args = json.loads(raw_args_str, strict=False)
            except Exception:
                continue
        if (
            isinstance(parsed_args, dict)
            and isinstance(parsed_args.get("content"), str)
            and len(parsed_args["content"]) > min_write_chars
        ):
            c_body = parsed_args["content"]
            path_lbl = str(parsed_args.get("path") or "unknown")
            tc_id = str(tc.get("id") or "")
            status = outcomes.get(tc_id) or outcomes.get(_norm_rel_path(path_lbl)) or "PENDING"
            receipt = _build_write_file_compaction_receipt(
                c_body=c_body,
                path_lbl=path_lbl,
                write_status=status,
            )
            compact_args = json.dumps({"path": path_lbl, "content": receipt}, ensure_ascii=False)
            chars_stripped += max(0, len(raw_args_str) - len(compact_args))
            fn["arguments"] = compact_args
    return chars_stripped


def sanitize_assistant_message_with_metrics(
    raw_msg: Dict[str, Any],
    strip_reasoning: bool = True,
    compact_file_writes: bool = True,
    inline_written: Optional[List[str]] = None,
    is_truncated_empty: bool = False,
    write_compaction_min_chars: int = DEFAULT_WRITE_COMPACTION_MIN_CHARS,
    compact_native_tool_writes: Optional[bool] = None,
    tool_write_outcomes: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, Any], int]:
    """
    Append-only single-pass history hygiene applied ONCE before inserting into history.
    Preserves earlier turns byte-identically for Strata Conversation Cache reuse.
    When `compact_native_tool_writes=False`, native `write_file` arguments remain intact
    until post-execution compaction via `compact_assistant_tool_writes_in_place`.
    """
    history_msg = copy.deepcopy(raw_msg)
    chars_stripped = 0
    min_write_chars = max(0, int(write_compaction_min_chars))
    should_compact_native = (
        bool(compact_file_writes)
        if compact_native_tool_writes is None
        else bool(compact_native_tool_writes)
    )
    outcomes = tool_write_outcomes or {}

    if strip_reasoning and history_msg.get("reasoning_content"):
        chars_stripped += len(str(history_msg.get("reasoning_content") or ""))
        history_msg.pop("reasoning_content", None)

    if history_msg.get("tool_calls"):
        for tc in history_msg["tool_calls"]:
            fn = tc.get("function") or {}
            fn_name = str(fn.get("name") or "")
            raw_args = str(fn.get("arguments") or "{}")
            try:
                parsed_args = json.loads(raw_args, strict=False)
            except Exception:
                replacement = json.dumps({"_truncated_json_recovered": True})
                chars_stripped += max(0, len(raw_args) - len(replacement))
                fn["arguments"] = replacement
                continue

            if (
                should_compact_native
                and fn_name == "write_file"
                and isinstance(parsed_args, dict)
                and isinstance(parsed_args.get("content"), str)
                and len(parsed_args["content"]) > min_write_chars
            ):
                c_body = parsed_args["content"]
                path_lbl = str(parsed_args.get("path") or "unknown")
                tc_id = str(tc.get("id") or "")
                status = outcomes.get(tc_id) or outcomes.get(_norm_rel_path(path_lbl)) or "PENDING"
                receipt = _build_write_file_compaction_receipt(
                    c_body=c_body,
                    path_lbl=path_lbl,
                    write_status=status,
                )
                compact_args = json.dumps({"path": path_lbl, "content": receipt}, ensure_ascii=False)
                chars_stripped += max(0, len(raw_args) - len(compact_args))
                fn["arguments"] = compact_args

    content_val = history_msg.get("content")
    if isinstance(content_val, str) and content_val:
        if compact_file_writes and inline_written:
            written_set = {_norm_rel_path(p) for p in inline_written if _norm_rel_path(p)}

            def _compact_inline(match: re.Match[str]) -> str:
                nonlocal chars_stripped
                fpath = match.group(1)
                body = match.group(2)
                if len(body) <= min_write_chars:
                    return match.group(0)
                if _norm_rel_path(fpath) not in written_set:
                    return match.group(0)
                sym_summary = extract_compact_symbol_summary(body, path_lbl=fpath)
                sym_part = f" Top-level symbols: {sym_summary}." if sym_summary else ""
                b_sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()[:16]
                rep = (
                    f'<file path="{fpath}">[compacted from history: ORCHESTRATOR COMPACTED (NOT FILE CONTENT) — '
                    f'WRITE STATUS: SUCCESS | {len(body)} chars, {body.count(chr(10)) + 1} lines, sha256={b_sha}. '
                    f'Content was ALREADY written intact to disk; only this chat-history copy was shortened to save tokens.{sym_part} '
                    f'Write success alone is NOT project verification. Do NOT re-read solely to prove the write succeeded. '
                    f'NEVER copy, echo, or imitate this placeholder text.]</file>'
                )
                chars_stripped += max(0, len(match.group(0)) - len(rep))
                return rep

            content_val = re.sub(
                r'<file\s+[^>]*\bpath=["\']([^"\']+)["\'][^>]*>(.*?)</file>',
                _compact_inline,
                content_val,
                flags=re.DOTALL,
            )
            history_msg["content"] = content_val

        if is_truncated_empty and len(content_val) > 1200:
            short_notice = (
                f"[truncated response omitted from history ({len(content_val)} chars; finish_reason=length). "
                "Emit concise tool calls or one file per turn.]"
            )
            chars_stripped += max(0, len(content_val) - len(short_notice))
            history_msg["content"] = short_notice

    return history_msg, chars_stripped

def sanitize_assistant_message_for_history(
    raw_msg: Dict[str, Any],
    write_compaction_min_chars: int = DEFAULT_WRITE_COMPACTION_MIN_CHARS,
) -> Dict[str, Any]:
    msg, _ = sanitize_assistant_message_with_metrics(
        raw_msg,
        strip_reasoning=True,
        compact_file_writes=True,
        write_compaction_min_chars=write_compaction_min_chars,
    )
    return msg


def record_edit_and_check_thrashing(
    config: Any,
    events: EventBus,
    file_edit_streak: Dict[str, int],
    paths: List[str],
    exempt_prefixes: Tuple[str, ...] = ANTI_THRASHING_EXEMPT_PREFIXES,
    exempt_paths: Optional[List[str]] = None,
) -> Optional[str]:
    """Detect repetitive edit/rewrite loops on the same file without passing checks."""
    raw_limit = getattr(config, "max_same_file_edits", 4)
    if raw_limit is None or int(raw_limit) <= 0:
        return None
    threshold = int(raw_limit)
    flagged: List[Tuple[str, int]] = []
    for raw_p in paths:
        p = (raw_p or "").strip().replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        if not is_substantive_path(p, exempt_prefixes=exempt_prefixes):
            continue
        if exempt_paths:
            norm_exempt = [str(ep).strip().replace("\\", "/").lstrip("./").rstrip("/") for ep in exempt_paths if str(ep).strip()]
            if any(p == ep or p.startswith(ep + "/") for ep in norm_exempt):
                continue
        count = file_edit_streak.get(p, 0) + 1
        file_edit_streak[p] = count
        if count >= threshold and (count - threshold) % 2 == 0:
            flagged.append((p, count))

    if not flagged:
        return None

    summary = ", ".join(f"'{p}' ({n} edits)" for p, n in flagged)
    events.emit(
        EventType.LOG,
        f"[ANTI-THRASHING GUARD] Repeated edits without passing checks on: {summary}",
        level="warning",
    )
    return (
        f"[ORCHESTRATOR ANTI-THRASHING GUARD] You have edited {summary} repeatedly in this phase "
        "without passing verification checks. STOP micro-tweaking line numbers, comments, or retrying "
        "the exact same approach in a loop. Step back, inspect the root cause of the failing assertion, "
        "switch strategy, use `restore_backup` if a file regressed, or report an explicit blocker if a "
        "locked prior-phase contract prevents progress."
    )


def update_read_probe_stall(
    config: Any,
    events: EventBus,
    *,
    read_probe_streak: int,
    checks_passed_idle: bool,
    substantive_edit: bool,
    ran_checks: bool,
    checks_passed: bool,
    tool_names: List[str],
    exempt_terminal_log_read: bool = False,
    phase_mode: str = "implement",
    is_duplicate_probe: bool = False,
    audit_total_probes: int = 0,
    audit_soft_cap: int = 40,
) -> Tuple[int, bool, Optional[str]]:
    """Soft nudge when the model stalls in consecutive read/search/probe turns without editing or closing."""
    if substantive_edit:
        return 0, False, None
    if ran_checks:
        return 0, bool(checks_passed), None
    if exempt_terminal_log_read:
        return read_probe_streak, checks_passed_idle, None

    raw_limit = getattr(config, "max_read_probe_streak", 6)
    if raw_limit is None or int(raw_limit) <= 0:
        return read_probe_streak, checks_passed_idle, None

    if not tool_names or "complete_phase" in tool_names:
        return read_probe_streak, checks_passed_idle, None

    mode = str(phase_mode or "implement").strip().lower()
    base_limit = int(raw_limit)
    if mode == "audit" and not checks_passed_idle:
        if not is_duplicate_probe:
            if audit_soft_cap > 0 and audit_total_probes >= audit_soft_cap and (audit_total_probes - audit_soft_cap) % 10 == 0:
                events.emit(
                    EventType.LOG,
                    f"[AUDIT SOFT CAP] Reached {audit_total_probes} audit read/probe turns.",
                    level="warning",
                )
                return (
                    read_probe_streak,
                    checks_passed_idle,
                    f"[ORCHESTRATOR AUDIT BUDGET HINT] You have completed {audit_total_probes} audit read/probe turns. "
                    "Consolidate your verified findings into the report and prepare to call `complete_phase` if coverage is sufficient.",
                )
            return read_probe_streak, checks_passed_idle, None
        new_streak = read_probe_streak + 1
        effective_limit = base_limit
    else:
        new_streak = read_probe_streak + 1
        effective_limit = min(3, base_limit) if checks_passed_idle else base_limit

    if new_streak >= effective_limit and (new_streak - effective_limit) % 2 == 0:
        mode_label = "post-verification" if checks_passed_idle else "read/probe"
        events.emit(
            EventType.LOG,
            f"[READ/PROBE STALL GUARD] {new_streak} consecutive {mode_label} turns without substantive edits.",
            level="warning",
        )
        if checks_passed_idle:
            nudge = (
                f"[ORCHESTRATOR READ/PROBE STALL GUARD] Verification checks (`run_checks`) ALREADY PASSED "
                f"and you have spent {new_streak} consecutive turns only reading/probing without substantive edits. "
                "STOP doing redundant verification reads and call `complete_phase` now "
                "(unless a concrete remaining deliverable still needs to be written)."
            )
        else:
            nudge = (
                f"[ORCHESTRATOR READ/PROBE STALL GUARD] You have spent {new_streak} consecutive turns "
                "only reading, searching, or running probes without any substantive workspace edit or `run_checks`. "
                "STOP exploring in circles: apply the concrete edit now, run `run_checks`, or call `complete_phase` / report a clear blocker."
            )
        return new_streak, checks_passed_idle, nudge

    return new_streak, checks_passed_idle, None