"""
Terminal output sanitization, secret redaction, heuristic command risk analysis,
4-tier application-level command policy, process-creation escape guards, and
protected control-plane access restrictions for LAPO.

Security boundary note:
All command inspection and path-based checks in this module are **application/policy-level
controls** enforced on model-invoked `run_terminal` commands — they are NOT an OS-level
sandbox or kernel security boundary.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


class TerminalPolicyTier(str, Enum):
    """4-tier command policy separating hard blocks, mandatory approval, uncertain review, and normal execution."""

    HARD_DENY = "hard_deny"
    MANDATORY_APPROVAL = "mandatory_approval"
    UNCERTAIN_ROUTE_REVIEW = "uncertain_route_review"
    ALLOW_WITHIN_CAPABILITY = "allow_within_capability"


@dataclass
class TerminalPolicyDecision:
    tier: TerminalPolicyTier
    code: str
    reason: str
    risk_level: str
    risk_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["tier"] = self.tier.value
        return payload


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-Z\\-_]")

# Secret redaction patterns (specific tokens first, then generic key=value pairs)
_SECRET_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1***:***@"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s\"',;]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{12,})"), r"\1[REDACTED]"),
    (re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(glpat-[A-Za-z0-9_\-]{16,})\b"), "[REDACTED_GL_TOKEN]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{16,})\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r"(?i)(\b[A-Z0-9_]*(?:API_KEY|ACCESS_KEY|SECRET_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|AUTH_KEY)"
            r"\b\s*[:=]\s*['\"]?)([^\s'\"`,;}{]{4,})(['\"]?)"
        ),
        r"\1[REDACTED]\3",
    ),
)

# High-risk command pattern heuristics (for approval dialog warnings & audit trail; NOT a sandbox)
_RISK_RULES: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    (
        "HIGH",
        "Remote download piped directly to shell/interpreter",
        re.compile(
            r"(?i)(?:curl|wget|iwr|invoke-webrequest|invoke-restmethod)[^\n|;]*(?:\|\s*(?:sh|bash|zsh|pwsh|powershell|iex|invoke-expression|python)|;\s*(?:iex|sh|bash))",
        ),
    ),
    (
        "HIGH",
        "Encoded PowerShell command payload (-EncodedCommand / -enc)",
        re.compile(r"(?i)(?:powershell|pwsh)[^\n]*\s-(?:enc|encodedcommand)\b"),
    ),
    (
        "HIGH",
        "Touches protected LAPO internal paths (.orchestrator / backup / user_request.json)",
        re.compile(r"(?i)(?:^|[\s/\\\"'])(?:\.orchestrator|backup|user_request\.json)(?:[\s/\\\"']|$)"),
    ),
    (
        "HIGH",
        "Destructive recursive file deletion command",
        re.compile(
            r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\bremove-item\b[^\n]*-recurse|\bdel\s+/[sqf]|\brd\s+/s|\brmdir\s+/s)"
        ),
    ),
    (
        "MEDIUM",
        "Privilege escalation or system-level modification (sudo/reg/netsh/sc/chmod)",
        re.compile(r"(?i)(?:^|[;&|]\s*)(?:sudo|su|runas|reg\s+(?:add|delete)|sc\s+(?:config|delete)|netsh|bcdedit|diskpart)\b"),
    ),
    (
        "MEDIUM",
        "Network exfiltration / outbound transfer command",
        re.compile(r"(?i)\b(?:curl|wget|nc|ncat|ssh|scp|sftp|invoke-webrequest|invoke-restmethod|certutil)\b"),
    ),
)


@dataclass
class TerminalApprovalRequest:
    command: str
    shell: str
    cwd: str
    profile: str
    phase_id: int
    timeout_s: int
    risk_level: str  # "LOW" | "MEDIUM" | "HIGH"
    risk_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


TerminalApprovalCallback = Callable[[TerminalApprovalRequest], Tuple[bool, str]]


def strip_ansi_codes(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text or "")


def redact_secrets(text: str, extra_secrets: Optional[List[str]] = None) -> str:
    """Scrub API keys, tokens, credentials, and explicit runtime secrets from text."""
    if not text:
        return ""
    out = text
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    if extra_secrets:
        for secret in extra_secrets:
            s = (secret or "").strip()
            if len(s) >= 6 and s not in ("strata-local", "localhost", "127.0.0.1"):
                out = out.replace(s, "[REDACTED_SECRET]")
    return out


def analyze_command_risk(command: str) -> Tuple[str, List[str]]:
    """
    Heuristic risk analyzer for user approval UI and audit logs.
    Returns `(highest_level, reasons)` where level is 'LOW', 'MEDIUM', or 'HIGH'.
    """
    reasons: List[str] = []
    highest = "LOW"
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    for level, desc, pattern in _RISK_RULES:
        if pattern.search(command or ""):
            reasons.append(f"[{level}] {desc}")
            if order[level] > order[highest]:
                highest = level
    return highest, reasons


# ---------------------------------------------------------------------------
# Known Process-Creation / Job-Object Escape Brokers (Application Policy)
# Scoped to process-creation/task-execution verbs; read-only queries such as
# `Get-CimInstance Win32_OperatingSystem`, `Get-ScheduledTask`, and
# `schtasks /query` are intentionally NOT blocked here.
# ---------------------------------------------------------------------------
_PROCESS_ESCAPE_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "WMI/CIM Win32_Process.Create out-of-job process creation is forbidden via run_terminal.",
        re.compile(
            r"(?i)(?:"
            r"\binvoke-cimmethod\b[^\n;|&]*\bwin32_process\b[^\n;|&]*\bcreate\b|"
            r"\binvoke-cimmethod\b[^\n;|&]*-methodname\s+['\"]?create\b|"
            r"\binvoke-wmimethod\b[^\n;|&]*\bwin32_process\b[^\n;|&]*\bcreate\b|"
            r"\binvoke-wmimethod\b[^\n;|&]*-name\s+['\"]?create\b|"
            r"\bwin32_process\b[^\n;|&]*\.create\s*\(|"
            r"\[\s*wmiclass\s*\][^\n;|&]*win32_process|"
            r"\bwmic(?:\.exe)?\b[^\n;|&]*\bprocess\b[^\n;|&]*\bcall\b[^\n;|&]*\bcreate\b"
            r")"
        ),
    ),
    (
        "Task Scheduler task creation, modification, or execution is forbidden via run_terminal.",
        re.compile(
            r"(?i)(?:"
            r"\bschtasks(?:\.exe)?\b[^\n;|&]*[/-](?:create|run|change|end|delete)\b|"
            r"\b(?:register-scheduledtask|start-scheduledtask|set-scheduledtask|register-scheduledjob|start-scheduledjob)\b"
            r")"
        ),
    ),
    (
        "Windows Service creation or modification is forbidden via run_terminal.",
        re.compile(
            r"(?i)(?:"
            r"(?:^|[;&|]\s*)sc(?:\.exe)?\s+(?:create|config|start)\b|"
            r"\b(?:new-service|set-service)\b"
            r")"
        ),
    ),
    (
        "Out-of-process COM shell execution (WScript.Shell / Shell.Application) is forbidden via run_terminal.",
        re.compile(
            r"(?i)(?:"
            r"\bnew-object\b[^\n;|&]*-comobject\s+['\"]?(?:wscript\.shell|shell\.application)['\"]?|"
            r"\bcreateobject\s*\(\s*['\"](?:wscript\.shell|shell\.application)['\"]\s*\)|"
            r"\.shellexecute\s*\("
            r")"
        ),
    ),
)


def is_process_escape_command(command: str) -> Tuple[bool, str]:
    """
    Application-level guard that blocks known Windows process-creation brokers capable
    of launching detached processes outside the active Job Object (e.g. WMI/CIM
    `Win32_Process.Create`, `schtasks /create|/run`, `Register-ScheduledTask`, COM shell exec).
    Read-only queries (`Get-CimInstance`, `schtasks /query`, `Get-ScheduledTask`) remain permitted.
    """
    cmd = (command or "").strip()
    if not cmd:
        return False, ""
    for reason, pattern in _PROCESS_ESCAPE_RULES:
        if pattern.search(cmd):
            return True, reason
    return False, ""


# ---------------------------------------------------------------------------
# Protected Control-Plane Read/Write Restrictions (Application Policy)
# ---------------------------------------------------------------------------
_PROTECTED_CONTROL_FILENAMES = frozenset(
    {
        "locks.json",
        "repair_queue.json",
        "executor_requests.json",
        "phase_lock_requests.json",
        "phase_execution_plan.json",
        "state.json",
        "user_request.json",
        "terminal_audit.jsonl",
        "laya_supervision.jsonl",
        "verification_cache.json",
    }
)
_PROTECTED_CONTROL_FILENAME_RE = re.compile(
    r"(?i)(?:^|[\s/\\\"'(=,:;])(?:"
    r"locks\.json|repair_queue\.json|executor_requests\.json|"
    r"phase_lock_requests\.json|phase_execution_plan\.json|"
    r"user_request\.json|readed_user_request_[^\s\"';|&]*|"
    r"terminal_audit\.jsonl|laya_supervision\.jsonl|verification_cache\.json"
    r")(?:[\s\"';|&),]|$)"
)
_QUARANTINE_PATH_RE = re.compile(r"(?i)(?:\.orchestrator[/\\]|^|[\s/\\\"'(=,:;])quarantine(?:[/\\]|$|\b)")
_ORCHESTRATOR_DIR_RE = re.compile(r"(?i)(?:^|[\s/\\\"'(=,:;])\.orchestrator(?:[/\\][^\s\"';|&)]*)?")
_TERMINAL_LOG_BASENAME_RE = re.compile(r"^terminal_[A-Za-z0-9_.-]+\.log$", re.IGNORECASE)
_STATE_MUTATION_VERB_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:copy-item|move-item|remove-item|set-content|add-content|out-file|clear-content|new-item|rename-item)\b|"
    r"\b(?:cp|mv|rm|del|erase|rmdir|rd|ren|rename|copy|xcopy|robocopy|tee|truncate)\b|"
    r"\b(?:writefilesync|writefile|appendfilesync|unlink|unlinksync|rmsync|copyfilesync|renamesync)\b|"
    r"\b(?:write_text|write_bytes|shutil\.copy|shutil\.copy2|shutil\.move|os\.replace|os\.remove|os\.unlink)\b|"
    r"\bsed\s+-i\b|\bperl\s+-i\b|"
    r"(?:^|[^0-9])>{1,2}\s*['\"]?[^\s]*|"
    r"open\([^)]*['\"][wa+][b+]?['\"]"
    r")"
)
_PATH_TOKEN_SPLIT_RE = re.compile(r"[\s\"'`;|&(),=<>]+")


def _norm_case(p: Path) -> str:
    s = str(p)
    return s.lower() if os.name == "nt" else s


def _is_path_inside(target: Path, root: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        pass
    if os.name == "nt":
        t_s = _norm_case(target).rstrip("\\/")
        r_s = _norm_case(root).rstrip("\\/")
        return t_s == r_s or t_s.startswith(r_s + "\\") or t_s.startswith(r_s + "/")
    return False


def _is_allowed_readonly_terminal_log(target: Path, protected_roots: List[Path]) -> bool:
    """
    Allow strictly read-only access ONLY to `<protected_root>/logs/terminal_<name>.log`.
    `terminal_audit.jsonl` and all other control-plane files are explicitly denied.
    """
    name = target.name
    if not _TERMINAL_LOG_BASENAME_RE.match(name):
        return False
    for root in protected_roots:
        logs_dir = (root / "logs").resolve()
        if _is_path_inside(target, logs_dir) and _norm_case(target.parent) == _norm_case(logs_dir):
            return True
    return False


def _extract_candidate_path_tokens(cmd: str) -> List[str]:
    tokens: List[str] = []
    for raw in _PATH_TOKEN_SPLIT_RE.split(cmd):
        tok = raw.strip().strip("'\"")
        if not tok or tok.startswith("-"):
            continue
        tokens.append(tok)
    return tokens


def is_protected_orchestrator_access(
    command: str,
    *,
    workspace_root: Optional[Path] = None,
    state_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Application-level guard blocking both READ and WRITE access to LAPO control-plane
    paths (`.orchestrator/`, external `state_dir`, `quarantine/`, `locks.json`,
    `repair_queue.json`, `executor_requests.json`, `terminal_audit.jsonl`, `user_request.json`,
    etc.) from model-invoked `run_terminal` commands across ALL terminal profiles.

    Narrow exception: read-only inspection of `.orchestrator/logs/terminal_<name>.log`
    (no mutation verbs, no wildcards, never `terminal_audit.jsonl`).
    Resolves relative traversals and symlinks/junctions against `workspace_root` when provided.
    """
    cmd = (command or "").strip()
    if not cmd:
        return False, ""

    # 1. Quarantine is unconditionally off-limits (read or write).
    if re.search(r"(?i)\.orchestrator[/\\]quarantine(?:[/\\]|$|\b)", cmd):
        return (
            True,
            "Access to '.orchestrator/quarantine' via run_terminal is forbidden. "
            "Use request_locked_file_edit to request user-authorized unlock instead of bypassing file locks.",
        )

    # 2. Explicit protected control-plane filenames (including terminal_audit.jsonl) are always blocked.
    if _PROTECTED_CONTROL_FILENAME_RE.search(cmd):
        return (
            True,
            "Reading or mutating LAPO internal control-plane files (.orchestrator / locks.json / "
            "repair_queue.json / executor_requests.json / phase_execution_plan.json / terminal_audit.jsonl / "
            "user_request.json) via run_terminal is strictly forbidden. "
            "Use request_locked_file_edit for locked files.",
        )

    protected_roots: List[Path] = []
    ws_resolved: Optional[Path] = None
    if workspace_root is not None:
        try:
            ws_resolved = workspace_root.resolve()
            protected_roots.append((ws_resolved / ".orchestrator").resolve())
        except Exception:
            ws_resolved = None
    if state_dir is not None:
        try:
            sd_resolved = state_dir.resolve()
            if all(_norm_case(sd_resolved) != _norm_case(r) for r in protected_roots):
                protected_roots.append(sd_resolved)
        except Exception:
            pass

    has_mutation_verb = bool(_STATE_MUTATION_VERB_RE.search(cmd))
    tokens = _extract_candidate_path_tokens(cmd)

    # 3. Direct external state_dir textual match (even if nested inside inline script strings)
    if state_dir is not None:
        sd_str = str(state_dir).strip()
        if sd_str:
            sd_norm_fwd = sd_str.replace("\\", "/").rstrip("/")
            cmd_norm_fwd = cmd.replace("\\", "/")
            if (sd_norm_fwd.lower() in cmd_norm_fwd.lower()) if os.name == "nt" else (sd_norm_fwd in cmd_norm_fwd):
                # Check if EVERY token mentioning state_dir is an allowed read-only terminal_*.log
                sd_tokens = [
                    t
                    for t in tokens
                    if (
                        sd_norm_fwd.lower() in t.replace("\\", "/").lower()
                        if os.name == "nt"
                        else sd_norm_fwd in t.replace("\\", "/")
                    )
                ]
                if not sd_tokens or has_mutation_verb or any("*" in t or "?" in t for t in sd_tokens):
                    return (
                        True,
                        "Reading or mutating LAPO external state directory via run_terminal is strictly forbidden.",
                    )
                for tok in sd_tokens:
                    try:
                        resolved_tok = Path(tok).resolve()
                    except Exception:
                        return (
                            True,
                            "Reading or mutating LAPO external state directory via run_terminal is strictly forbidden.",
                        )
                    if not _is_allowed_readonly_terminal_log(resolved_tok, protected_roots):
                        return (
                            True,
                            "Reading or mutating LAPO external state directory via run_terminal is strictly forbidden.",
                        )

    # 4. Direct `.orchestrator` textual reference check (with narrow read-only terminal_*.log exception)
    orch_matches = [m.group(0).strip().strip("'\"(=,:;") for m in _ORCHESTRATOR_DIR_RE.finditer(cmd)]
    if orch_matches:
        if has_mutation_verb:
            return (
                True,
                "Mutating LAPO internal control-plane paths (.orchestrator / locks.json / repair_queue.json / "
                "executor_requests.json / user_request.json) via run_terminal is strictly forbidden. "
                "Use request_locked_file_edit for locked files.",
            )
        for raw_ref in orch_matches:
            norm_ref = raw_ref.replace("\\", "/")
            while norm_ref.startswith("./"):
                norm_ref = norm_ref[2:]
            norm_ref = norm_ref.lstrip("/")
            if "*" in norm_ref or "?" in norm_ref:
                return (
                    True,
                    "Wildcard access to '.orchestrator/' via run_terminal is forbidden.",
                )
            parts = [p for p in norm_ref.split("/") if p and p != "."]
            # Allowed ONLY if exact `.orchestrator/logs/terminal_<name>.log` (no traversal, no other file)
            if (
                len(parts) == 3
                and parts[0].lower() == ".orchestrator"
                and parts[1].lower() == "logs"
                and _TERMINAL_LOG_BASENAME_RE.match(parts[2])
            ):
                continue
            return (
                True,
                "Reading or mutating LAPO internal control-plane directory '.orchestrator/' via run_terminal "
                "is strictly forbidden (only read-only access to '.orchestrator/logs/terminal_*.log' is permitted).",
            )

    # 5. Normalized path & symlink/junction resolution against workspace_root and protected_roots
    if ws_resolved is not None and protected_roots:
        for tok in tokens:
            # Skip obvious non-path tokens (URLs, pure numbers)
            if "://" in tok or tok.isdigit():
                continue
            looks_like_path = (
                "/" in tok
                or "\\" in tok
                or tok.startswith(".")
                or tok.lower() in _PROTECTED_CONTROL_FILENAMES
                or (ws_resolved / tok).exists()
                or (ws_resolved / tok).is_symlink()
            )
            if not looks_like_path:
                continue
            try:
                cand = Path(tok)
                if not cand.is_absolute():
                    cand = ws_resolved / cand
                resolved = cand.resolve()
            except Exception:
                continue

            if any(_is_path_inside(resolved, root) for root in protected_roots):
                if not has_mutation_verb and "*" not in tok and "?" not in tok:
                    if _is_allowed_readonly_terminal_log(resolved, protected_roots):
                        continue
                return (
                    True,
                    f"Resolved path '{tok}' targets LAPO protected control-plane storage; "
                    "access via run_terminal is strictly forbidden.",
                )

    return False, ""


def is_protected_orchestrator_mutation(
    command: str,
    *,
    workspace_root: Optional[Path] = None,
    state_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Backward-compatible entrypoint delegating to `is_protected_orchestrator_access()`.
    Blocks both unauthorized read and write access to LAPO control-plane paths.
    """
    return is_protected_orchestrator_access(
        command,
        workspace_root=workspace_root,
        state_dir=state_dir,
    )


def classify_terminal_policy(
    *,
    command: str,
    deterministic_risk: str,
    deterministic_reasons: List[str],
    workspace_root: Optional[Path] = None,
    state_dir: Optional[Path] = None,
    laya_hard_block: bool = False,
    laya_block_reason: str = "",
    laya_mandatory_approval: bool = False,
    laya_uncertain_route: bool = False,
    laya_policy_note: str = "",
) -> TerminalPolicyDecision:
    """
    Combine deterministic application-level guards and optional Laya supervision into
    one of the 4 policy tiers:
      1. `HARD_DENY`: Control-plane access, process-escape broker, or Laya hard block.
      2. `MANDATORY_APPROVAL`: Deterministic HIGH risk or Laya semantic risk escalation
         (requires explicit operator approval even under `trusted_full_access`).
      3. `UNCERTAIN_ROUTE_REVIEW`: Laya uncertain/OOD route on an otherwise ALLOW command
         (forces approval in `approved_full_access`, audited pass-through in `trusted_full_access`).
      4. `ALLOW_WITHIN_CAPABILITY`: Standard profile rules apply.
    """
    blocked_internal, internal_reason = is_protected_orchestrator_access(
        command,
        workspace_root=workspace_root,
        state_dir=state_dir,
    )
    if blocked_internal:
        return TerminalPolicyDecision(
            tier=TerminalPolicyTier.HARD_DENY,
            code="TERMINAL_INTERNAL_STATE_GUARD",
            reason=internal_reason,
            risk_level="HIGH",
            risk_reasons=[f"[HIGH] {internal_reason}"],
        )

    blocked_escape, escape_reason = is_process_escape_command(command)
    if blocked_escape:
        return TerminalPolicyDecision(
            tier=TerminalPolicyTier.HARD_DENY,
            code="TERMINAL_PROCESS_ESCAPE_GUARD",
            reason=escape_reason,
            risk_level="HIGH",
            risk_reasons=[f"[HIGH] {escape_reason}"],
        )

    if laya_hard_block:
        return TerminalPolicyDecision(
            tier=TerminalPolicyTier.HARD_DENY,
            code="TERMINAL_COMMAND_BLOCKED_BY_LAYA",
            reason=laya_block_reason or "Blocked by Laya Supervisor high-risk classification.",
            risk_level="HIGH",
            risk_reasons=list(deterministic_reasons),
        )

    if deterministic_risk == "HIGH" or laya_mandatory_approval:
        reason = laya_policy_note if laya_mandatory_approval else (
            deterministic_reasons[0] if deterministic_reasons else "High-risk command requires explicit approval."
        )
        return TerminalPolicyDecision(
            tier=TerminalPolicyTier.MANDATORY_APPROVAL,
            code="TERMINAL_MANDATORY_APPROVAL_REQUIRED",
            reason=reason,
            risk_level=deterministic_risk,
            risk_reasons=list(deterministic_reasons),
        )

    if laya_uncertain_route:
        return TerminalPolicyDecision(
            tier=TerminalPolicyTier.UNCERTAIN_ROUTE_REVIEW,
            code="TERMINAL_UNCERTAIN_ROUTE_REVIEW",
            reason=laya_policy_note or "Laya uncertain route on otherwise allowed command.",
            risk_level=deterministic_risk,
            risk_reasons=list(deterministic_reasons),
        )

    return TerminalPolicyDecision(
        tier=TerminalPolicyTier.ALLOW_WITHIN_CAPABILITY,
        code="ALLOW_WITHIN_CAPABILITY",
        reason="Command within configured terminal capability.",
        risk_level=deterministic_risk,
        risk_reasons=list(deterministic_reasons),
    )
