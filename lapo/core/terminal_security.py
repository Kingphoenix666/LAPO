"""
Terminal output sanitization, secret redaction, heuristic command risk analysis,
and approval request models for LAPO v1.3.0.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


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


_INTERNAL_STATE_PATH_RE = re.compile(
    r"(?i)(?:^|[\s/\\\"'(=,:;])(?:\.orchestrator(?:[/\\][^\s\"';|&]*)?|"
    r"locks\.json|repair_queue\.json|executor_requests\.json|"
    r"phase_lock_requests\.json|user_request\.json|readed_user_request_)"
)
_QUARANTINE_PATH_RE = re.compile(r"(?i)\.orchestrator[/\\]quarantine(?:[/\\]|$|\b)")
_TERMINAL_LOG_ONLY_RE = re.compile(r"(?i)\.orchestrator[/\\]logs[/\\]terminal_[A-Za-z0-9_.-]+\.log")
_STATE_MUTATION_VERB_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:copy-item|move-item|remove-item|set-content|add-content|out-file|clear-content|new-item|rename-item)\b|"
    r"\b(?:cp|mv|rm|del|erase|rmdir|rd|ren|rename|copy|xcopy|robocopy|tee|truncate)\b|"
    r"\b(?:writefilesync|writefile|appendfilesync|unlink|unlinksync|rmsync|copyfilesync|renamesync)\b|"
    r"\b(?:write_text|write_bytes|shutil\.copy|shutil\.copy2|shutil\.move|os\.replace|os\.remove|os\.unlink)\b|"
    r"\bsed\s+-i\b|\bperl\s+-i\b|"
    r"(?:^|[^0-9])>{1,2}\s*['\"]?[^\s]*\.orchestrator|"
    r"open\([^)]*['\"][wa+][b+]?['\"]"
    r")"
)


def is_protected_orchestrator_mutation(command: str) -> Tuple[bool, str]:
    """
    Hard-block terminal commands that attempt to mutate LAPO internal control-plane state
    (`.orchestrator/`, `locks.json`, `repair_queue.json`, `executor_requests.json`,
    `user_request.json`) or copy quarantined files out of `.orchestrator/quarantine/`.
    Applies across all terminal profiles, including `trusted_full_access`.
    """
    cmd = (command or "").strip()
    if not cmd:
        return False, ""
    if _QUARANTINE_PATH_RE.search(cmd):
        return (
            True,
            "Access to '.orchestrator/quarantine' via run_terminal is forbidden. "
            "Use request_locked_file_edit to request user-authorized unlock instead of bypassing file locks.",
        )
    if not _INTERNAL_STATE_PATH_RE.search(cmd):
        return False, ""
    if _STATE_MUTATION_VERB_RE.search(cmd):
        return (
            True,
            "Mutating LAPO internal control-plane paths (.orchestrator / locks.json / repair_queue.json / "
            "executor_requests.json / user_request.json) via run_terminal is strictly forbidden. "
            "Use request_locked_file_edit for locked files.",
        )
    return False, ""