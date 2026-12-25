"""
Multi-Workspace & Custom Access Rule policy engine for LAPO v1.6.0 MCP Server.

Zero dependency on `lapo.config` or the `mcp` SDK so both LAPO's main GUI/CLI
(Python >= 3.10) and the isolated `.venv_mcp` server (Python >= 3.11) can share
identical validation and enforcement logic without circular imports.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Canonical MCP tool inventory grouped by risk level
MCP_READ_ONLY_TOOLS: Tuple[str, ...] = (
    "lapo_get_capabilities",
    "lapo_list_workspaces",
    "lapo_get_status",
    "lapo_get_phase_plan",
    "lapo_list_locks",
    "lapo_list_files",
    "lapo_read_file",
    "lapo_get_report",
    "lapo_get_usage",
)

MCP_CHECK_TOOLS: Tuple[str, ...] = ("lapo_run_checks",)

MCP_WRITE_TOOLS: Tuple[str, ...] = (
    "lapo_write_file",
    "lapo_patch_file",
    "lapo_delete_file",
)

# Contract 1.1 additive read & control tools (registered only when control surface is active;
# kept separate from MCP_ALL_TOOLS to preserve exact 13-tool v1.6.0 Contract 1.0 compatibility).
MCP_CONTRACT11_READ_TOOLS: Tuple[str, ...] = (
    "lapo_get_workspace_activity",
    "lapo_get_workspace_revision",
    "lapo_list_snapshots",
    "lapo_get_prompt_status",
    "lapo_list_executor_requests",
)

# Non-mutating IDE inspection / read-only Q&A tools (allowed under read_only workspace rule for
# authorized non-observer operators, strictly denied to observers).
MCP_CONTRACT11_IDE_INSPECT_TOOLS: Tuple[str, ...] = (
    "lapo_get_runtime_settings",
    "lapo_discover_models",
    "lapo_ask_prompt",
)

# Mutating / execution-affecting workspace control tools (STRICTLY DENIED on read_only and
# read_only_plus_checks workspace rules for ALL principals including legacy and admin).
MCP_CONTRACT11_WORKSPACE_MUTATION_TOOLS: Tuple[str, ...] = (
    "lapo_submit_live_request",
    "lapo_review_action",
    "lapo_decide_executor_request",
    "lapo_execution_control",
    "lapo_update_runtime_settings",
    "lapo_run_prompt",
)

# Server-level administration tools (STRICTLY DENIED for observers, unauthenticated callers,
# and legacy tokens to prevent self-escalation from read_only to workspace_full_access).
MCP_CONTRACT11_SERVER_ADMIN_TOOLS: Tuple[str, ...] = (
    "lapo_manage_workspace",
)

# Tools that require a non-legacy multi-identity principal with explicit permission
MCP_CONTRACT11_NON_LEGACY_ONLY_TOOLS = frozenset(
    ("lapo_manage_workspace", "lapo_review_action", "lapo_decide_executor_request")
)

MCP_CONTRACT11_CONTROL_TOOLS: Tuple[str, ...] = (
    MCP_CONTRACT11_IDE_INSPECT_TOOLS
    + MCP_CONTRACT11_WORKSPACE_MUTATION_TOOLS
    + MCP_CONTRACT11_SERVER_ADMIN_TOOLS
)

MCP_CONTRACT11_ALL_TOOLS: Tuple[str, ...] = MCP_CONTRACT11_READ_TOOLS + MCP_CONTRACT11_CONTROL_TOOLS
MCP_CONTRACT11_TOOLS_SET = frozenset(MCP_CONTRACT11_ALL_TOOLS)

# Tools strictly forbidden to `observer` identities regardless of workspace rule profile
OBSERVER_FORBIDDEN_TOOLS = frozenset(MCP_WRITE_TOOLS + MCP_CHECK_TOOLS + MCP_CONTRACT11_CONTROL_TOOLS)

# Canonical identity permission requirements per core & Contract 1.1 MCP tool (Identity Permission ∩ Workspace Rule).
# Enforced server-side for all non-legacy multi-identity principals.
MCP_TOOL_REQUIRED_PERMISSIONS: Dict[str, Tuple[str, ...]] = {
    "lapo_get_capabilities": (),
    "lapo_list_workspaces": (),
    "lapo_get_status": ("observe_project",),
    "lapo_get_phase_plan": ("observe_project",),
    "lapo_list_locks": ("observe_project",),
    "lapo_get_report": ("observe_project",),
    "lapo_get_usage": ("observe_project",),
    "lapo_list_files": ("read_source",),
    "lapo_read_file": ("read_source",),
    "lapo_run_checks": ("run_checks",),
    "lapo_write_file": ("write_workspace",),
    "lapo_patch_file": ("write_workspace",),
    "lapo_delete_file": ("write_workspace",),
    "lapo_get_workspace_activity": ("observe_project",),
    "lapo_get_workspace_revision": ("read_source",),
    "lapo_list_snapshots": ("read_snapshots",),
    "lapo_get_prompt_status": ("observe_project",),
    "lapo_list_executor_requests": ("observe_project",),
    "lapo_get_runtime_settings": ("manage_runtime_settings",),
    "lapo_discover_models": ("manage_runtime_settings",),
    "lapo_ask_prompt": ("observe_project", "read_source"),
    "lapo_submit_live_request": ("issue_live_request",),
    "lapo_review_action": ("manage_review_decisions",),
    "lapo_decide_executor_request": ("manage_review_decisions",),
    "lapo_execution_control": ("control_execution",),
    "lapo_manage_workspace": ("manage_workspaces",),
    "lapo_update_runtime_settings": ("manage_runtime_settings",),
    "lapo_run_prompt": ("control_execution",),
}

MCP_ALL_TOOLS: Tuple[str, ...] = MCP_READ_ONLY_TOOLS + MCP_CHECK_TOOLS + MCP_WRITE_TOOLS
MCP_ALL_TOOLS_SET = frozenset(MCP_ALL_TOOLS)
MCP_EXTENDED_TOOLS_SET = frozenset(MCP_ALL_TOOLS + MCP_CONTRACT11_ALL_TOOLS)


def _missing_principal_permission(principal: Optional[Any], tool_name: str) -> Optional[str]:
    """Return the first required semantic permission missing on a non-legacy principal, if any."""
    if principal is None or bool(getattr(principal, "is_legacy_token", False)):
        return None
    if tool_name not in MCP_TOOL_REQUIRED_PERMISSIONS:
        # Fail closed by default for any future tool lacking an explicit permission mapping.
        return f"unmapped_tool_permission:{tool_name}"
    required = MCP_TOOL_REQUIRED_PERMISSIONS[tool_name]
    if not required or not hasattr(principal, "has_permission"):
        return None
    for perm in required:
        if not principal.has_permission(perm):
            return perm
    return None


def evaluate_workspace_manage_access(
    principal: Optional[Any],
    *,
    action: str,
    target_alias: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Central fail-closed authorization check for server-level workspace registry mutations
    (`POST /api/v1/workspaces` and `lapo_manage_workspace`).

    Rules:
    - Unauthenticated (`principal is None`), inactive, observer, and legacy tokens are DENIED.
    - Caller MUST hold `manage_workspaces` permission (admin role).
    - If principal is workspace-scoped (`allowed_workspaces` non-empty):
      - `add` / `register` is DENIED (global admin scope required).
      - `update` / `remove` MUST target an alias permitted by `can_access_workspace(target_alias)`.
    """
    if principal is None:
        return False, "Workspace management requires an authenticated non-legacy admin identity."
    if hasattr(principal, "is_active") and not principal.is_active():
        return False, f"MCP identity '{getattr(principal, 'actor_id', 'unknown')}' is inactive or revoked."
    if hasattr(principal, "is_observer") and principal.is_observer():
        return False, "Observer identities are strictly forbidden from managing workspaces."
    if bool(getattr(principal, "is_legacy_token", False)):
        return (
            False,
            "Legacy Bearer tokens cannot manage workspaces or change workspace rules (prevents privilege escalation). "
            "Create and use a Vault 'admin' token instead.",
        )
    missing = _missing_principal_permission(principal, "lapo_manage_workspace")
    if missing is not None:
        return False, f"Identity '{getattr(principal, 'actor_id', 'unknown')}' lacks '{missing}' permission."

    allowed_ws = tuple(getattr(principal, "allowed_workspaces", ()) or ())
    act = str(action or "add").strip().lower()
    if allowed_ws:
        if act in ("add", "register"):
            return (
                False,
                "Workspace-scoped admin identities cannot register new global workspaces (global admin scope required).",
            )
        if act in ("update", "remove"):
            clean_target = normalize_identifier(str(target_alias or ""), fallback="").lower()
            if not clean_target or (hasattr(principal, "can_access_workspace") and not principal.can_access_workspace(clean_target)):
                return (
                    False,
                    f"Target workspace '{target_alias or ''}' is outside this identity's allowed_workspaces scope.",
                )
    return True, "Allowed by server workspace management policy."

DEFAULT_MCP_RULE_NAME = "read_only"

_IDENT_SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def normalize_identifier(raw: str, *, fallback: str = "default", max_len: int = 48) -> str:
    """Normalize a workspace alias or rule identifier into a safe slug."""
    cleaned = _IDENT_SAFE_RE.sub("_", str(raw or "").strip()).strip("._-")
    if not cleaned:
        return fallback
    return cleaned[:max_len]


def _normalize_rel_posix(rel_path: str) -> str:
    raw = str(rel_path or "").strip().replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    return raw.strip("/")


def match_glob_patterns(rel_path: str, patterns: Iterable[str]) -> bool:
    """
    Match a workspace-relative POSIX path against glob patterns.
    Supports basename globs (`*.lock`), directory globs (`src/**`), and `**/*.ext`.
    """
    norm = _normalize_rel_posix(rel_path)
    if not norm:
        return False
    basename = PurePosixPath(norm).name
    for raw_pat in patterns or ():
        pat = str(raw_pat or "").strip().replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if fnmatch.fnmatch(norm, pat):
            return True
        if "/" not in pat and fnmatch.fnmatch(basename, pat):
            return True
        if pat.startswith("**/"):
            sub = pat[3:]
            if fnmatch.fnmatch(norm, sub) or fnmatch.fnmatch(basename, sub):
                return True
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
    return False


def _clean_tool_list(raw: Optional[Iterable[str]], *, field_name: str) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in raw or ():
        name = str(item or "").strip()
        if not name:
            continue
        if name not in MCP_ALL_TOOLS_SET:
            raise ValueError(
                f"Unknown MCP tool '{name}' in {field_name}. Allowed: {', '.join(MCP_ALL_TOOLS)}."
            )
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _clean_glob_list(raw: Optional[Iterable[str]]) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in raw or ():
        pat = str(item or "").strip().replace("\\", "/")
        if pat and pat not in seen:
            seen.add(pat)
            out.append(pat)
    return out


@dataclass(frozen=True)
class McpPolicyDecision:
    """Structured result returned by `McpRuleProfile.evaluate_tool_access`."""

    allowed: bool
    requires_approval: bool
    reason: str
    rule_name: str
    tool_name: str
    rel_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "requires_approval": self.requires_approval,
            "reason": self.reason,
            "rule_name": self.rule_name,
            "tool_name": self.tool_name,
            "rel_path": self.rel_path,
        }


@dataclass
class McpRuleProfile:
    """
    Access-control rule profile applied per workspace on the LAPO MCP Server.
    Can be either one of the 4 built-in presets or a user-defined custom rule.
    """

    name: str
    label: str = ""
    description: str = ""
    builtin: bool = False
    allowed_tools: List[str] = field(default_factory=lambda: list(MCP_READ_ONLY_TOOLS))
    denied_tools: List[str] = field(default_factory=list)
    require_approval_tools: List[str] = field(default_factory=list)
    write_allow_globs: List[str] = field(default_factory=list)
    write_deny_globs: List[str] = field(default_factory=list)
    read_deny_globs: List[str] = field(default_factory=list)
    respect_file_locks: bool = True
    max_read_lines: int = 1000

    def __post_init__(self) -> None:
        self.name = normalize_identifier(self.name, fallback="custom_rule").lower()
        self.label = str(self.label or self.name).strip()
        self.description = str(self.description or "").strip()
        self.builtin = bool(self.builtin)
        self.allowed_tools = _clean_tool_list(self.allowed_tools, field_name=f"{self.name}.allowed_tools")
        self.denied_tools = _clean_tool_list(self.denied_tools, field_name=f"{self.name}.denied_tools")
        self.require_approval_tools = _clean_tool_list(
            self.require_approval_tools, field_name=f"{self.name}.require_approval_tools"
        )
        self.write_allow_globs = _clean_glob_list(self.write_allow_globs)
        self.write_deny_globs = _clean_glob_list(self.write_deny_globs)
        self.read_deny_globs = _clean_glob_list(self.read_deny_globs)
        self.respect_file_locks = bool(self.respect_file_locks)
        self.max_read_lines = max(0, int(self.max_read_lines))

    def effective_allowed_tools(self) -> List[str]:
        denied = set(self.denied_tools)
        return [t for t in self.allowed_tools if t not in denied]

    def effective_allowed_tools_for_principal(self, principal: Optional[Any] = None) -> List[str]:
        """Return effective tools after applying role-level guardrails and principal permissions."""
        base = self.effective_allowed_tools()
        if principal is None:
            return base
        if hasattr(principal, "is_active") and not principal.is_active():
            return []
        if hasattr(principal, "is_observer") and principal.is_observer():
            base = [t for t in base if t not in OBSERVER_FORBIDDEN_TOOLS]
        return [t for t in base if _missing_principal_permission(principal, t) is None]

    def is_write_capable(self) -> bool:
        eff = set(self.effective_allowed_tools())
        return any(t in eff for t in MCP_WRITE_TOOLS)

    def is_checks_capable(self) -> bool:
        return "lapo_run_checks" in set(self.effective_allowed_tools())

    def requires_approval_for(self, tool_name: str) -> bool:
        return str(tool_name or "").strip() in set(self.require_approval_tools)

    def summary_badge(self) -> str:
        if self.name == "read_only":
            return "Read-Only"
        if self.name == "read_only_plus_checks":
            return "Read + Checks"
        if self.name == "approval_first":
            return "Approval First"
        if self.name == "workspace_full_access":
            return "Workspace Full"
        eff = self.effective_allowed_tools()
        return f"Custom ({len(eff)} tools)"

    def evaluate_tool_access(
        self,
        tool_name: str,
        *,
        rel_path: Optional[str] = None,
        principal: Optional[Any] = None,
    ) -> McpPolicyDecision:
        """Evaluate whether `tool_name` (and optional workspace-relative `rel_path`) is permitted."""
        tool = str(tool_name or "").strip()
        if tool not in MCP_EXTENDED_TOOLS_SET:
            return McpPolicyDecision(
                allowed=False,
                requires_approval=False,
                reason=f"Unknown MCP tool '{tool}'.",
                rule_name=self.name,
                tool_name=tool,
                rel_path=rel_path,
            )

        if principal is not None:
            if hasattr(principal, "is_active") and not principal.is_active():
                actor_id = getattr(principal, "actor_id", "unknown")
                return McpPolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=f"MCP identity '{actor_id}' is disabled, revoked, or expired.",
                    rule_name=self.name,
                    tool_name=tool,
                    rel_path=rel_path,
                )
            if hasattr(principal, "is_observer") and principal.is_observer() and tool in OBSERVER_FORBIDDEN_TOOLS:
                actor_id = getattr(principal, "actor_id", "observer")
                return McpPolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=(
                        f"Observer identity '{actor_id}' is strictly forbidden from invoking "
                        f"mutating/execution tool '{tool}' regardless of workspace rule '{self.name}'."
                    ),
                    rule_name=self.name,
                    tool_name=tool,
                    rel_path=rel_path,
                )
            missing_perm = _missing_principal_permission(principal, tool)
            if missing_perm is not None:
                actor_id = getattr(principal, "actor_id", "unknown")
                return McpPolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=(
                        f"MCP identity '{actor_id}' lacks required permission '{missing_perm}' "
                        f"for tool '{tool}' (workspace rule '{self.name}' cannot expand identity permissions)."
                    ),
                    rule_name=self.name,
                    tool_name=tool,
                    rel_path=rel_path,
                )

        if tool in self.denied_tools:
            return McpPolicyDecision(
                allowed=False,
                requires_approval=False,
                reason=f"Tool '{tool}' is explicitly denied by MCP rule '{self.name}'.",
                rule_name=self.name,
                tool_name=tool,
                rel_path=rel_path,
            )

        if tool in MCP_CONTRACT11_TOOLS_SET:
            # Fail closed for unauthenticated control/mutation operations
            if tool in MCP_CONTRACT11_CONTROL_TOOLS and principal is None:
                return McpPolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=f"Control tool '{tool}' requires an authenticated principal with explicit permission.",
                    rule_name=self.name,
                    tool_name=tool,
                    rel_path=rel_path,
                )
            # Server-admin & review-decision tools MUST NOT be invoked via legacy tokens
            # (prevents privilege escalation such as flipping a read_only workspace to full access).
            if tool in MCP_CONTRACT11_NON_LEGACY_ONLY_TOOLS and (
                principal is None or bool(getattr(principal, "is_legacy_token", False))
            ):
                return McpPolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=(
                        f"Tool '{tool}' requires a non-legacy Vault identity with explicit permission "
                        f"(legacy tokens are denied)."
                    ),
                    rule_name=self.name,
                    tool_name=tool,
                    rel_path=rel_path,
                )
            # Strict Read-Only enforcement: ALL workspace-mutating / execution-affecting Contract 1.1 tools
            # are HARD DENIED whenever the workspace rule does not permit writes (e.g. read_only, read_only_plus_checks).
            if tool in MCP_CONTRACT11_WORKSPACE_MUTATION_TOOLS and not self.is_write_capable():
                return McpPolicyDecision(
                    allowed=False,
                    requires_approval=False,
                    reason=(
                        f"Tool '{tool}' is denied under non-writable MCP rule '{self.name}' "
                        f"(strict read-only protection)."
                    ),
                    rule_name=self.name,
                    tool_name=tool,
                    rel_path=rel_path,
                )
            needs_approval = tool in self.require_approval_tools
            return McpPolicyDecision(
                allowed=True,
                requires_approval=needs_approval,
                reason=f"Allowed by Contract 1.1 policy under MCP rule '{self.name}'.",
                rule_name=self.name,
                tool_name=tool,
                rel_path=rel_path,
            )

        if tool not in self.allowed_tools and tool != "lapo_get_capabilities":
            return McpPolicyDecision(
                allowed=False,
                requires_approval=False,
                reason=f"Tool '{tool}' is not enabled in MCP rule '{self.name}'.",
                rule_name=self.name,
                tool_name=tool,
                rel_path=rel_path,
            )

        norm_path = _normalize_rel_posix(rel_path) if rel_path is not None else None
        if norm_path:
            if tool in MCP_WRITE_TOOLS:
                if self.write_deny_globs and match_glob_patterns(norm_path, self.write_deny_globs):
                    return McpPolicyDecision(
                        allowed=False,
                        requires_approval=False,
                        reason=(
                            f"Write access to '{norm_path}' is blocked by write_deny_globs "
                            f"in MCP rule '{self.name}'."
                        ),
                        rule_name=self.name,
                        tool_name=tool,
                        rel_path=norm_path,
                    )
                if self.write_allow_globs and not match_glob_patterns(norm_path, self.write_allow_globs):
                    return McpPolicyDecision(
                        allowed=False,
                        requires_approval=False,
                        reason=(
                            f"Write access to '{norm_path}' is outside write_allow_globs "
                            f"in MCP rule '{self.name}'."
                        ),
                        rule_name=self.name,
                        tool_name=tool,
                        rel_path=norm_path,
                    )
            elif tool in ("lapo_read_file", "lapo_list_files"):
                if self.read_deny_globs and match_glob_patterns(norm_path, self.read_deny_globs):
                    return McpPolicyDecision(
                        allowed=False,
                        requires_approval=False,
                        reason=(
                            f"Read access to '{norm_path}' is blocked by read_deny_globs "
                            f"in MCP rule '{self.name}'."
                        ),
                        rule_name=self.name,
                        tool_name=tool,
                        rel_path=norm_path,
                    )

        needs_approval = tool in self.require_approval_tools
        return McpPolicyDecision(
            allowed=True,
            requires_approval=needs_approval,
            reason=(
                f"Tool '{tool}' requires explicit approval under MCP rule '{self.name}'."
                if needs_approval
                else f"Allowed by MCP rule '{self.name}'."
            ),
            rule_name=self.name,
            tool_name=tool,
            rel_path=norm_path,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "description": self.description,
            "builtin": self.builtin,
            "allowed_tools": list(self.allowed_tools),
            "denied_tools": list(self.denied_tools),
            "require_approval_tools": list(self.require_approval_tools),
            "write_allow_globs": list(self.write_allow_globs),
            "write_deny_globs": list(self.write_deny_globs),
            "read_deny_globs": list(self.read_deny_globs),
            "respect_file_locks": self.respect_file_locks,
            "max_read_lines": self.max_read_lines,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "McpRuleProfile":
        if not isinstance(data, dict):
            raise ValueError("McpRuleProfile data must be a dict.")
        return cls(
            name=str(data.get("name") or "custom_rule"),
            label=str(data.get("label") or ""),
            description=str(data.get("description") or ""),
            builtin=bool(data.get("builtin", False)),
            allowed_tools=list(data.get("allowed_tools") or list(MCP_READ_ONLY_TOOLS)),
            denied_tools=list(data.get("denied_tools") or []),
            require_approval_tools=list(data.get("require_approval_tools") or []),
            write_allow_globs=list(data.get("write_allow_globs") or []),
            write_deny_globs=list(data.get("write_deny_globs") or []),
            read_deny_globs=list(data.get("read_deny_globs") or []),
            respect_file_locks=bool(data.get("respect_file_locks", True)),
            max_read_lines=int(data.get("max_read_lines", 1000)),
        )


def _build_builtin_presets() -> Dict[str, McpRuleProfile]:
    presets = [
        McpRuleProfile(
            name="read_only",
            label="Read-Only (Safe Default)",
            description="Inspect workspace files, status, phase plan, locks, reports, and usage. Zero writes or command execution.",
            builtin=True,
            allowed_tools=list(MCP_READ_ONLY_TOOLS),
            denied_tools=[],
            require_approval_tools=[],
            respect_file_locks=True,
        ),
        McpRuleProfile(
            name="read_only_plus_checks",
            label="Read-Only + Phase Checks",
            description="All read-only tools plus running phase-defined verification checks (lapo_run_checks). No file writes.",
            builtin=True,
            allowed_tools=list(MCP_READ_ONLY_TOOLS + MCP_CHECK_TOOLS),
            denied_tools=[],
            require_approval_tools=[],
            respect_file_locks=True,
        ),
        McpRuleProfile(
            name="approval_first",
            label="Approval First (Guarded Write & Checks)",
            description="Read-only tools run immediately; all file writes, patches, deletes, and verification checks require approval.",
            builtin=True,
            allowed_tools=list(MCP_ALL_TOOLS),
            denied_tools=[],
            require_approval_tools=list(MCP_CHECK_TOOLS + MCP_WRITE_TOOLS),
            respect_file_locks=True,
        ),
        McpRuleProfile(
            name="workspace_full_access",
            label="Workspace Full Access (Confined)",
            description="Read, write, patch, delete, and run phase checks inside the workspace without approval prompts. Still enforces workspace confinement, sensitive-file guards, and FileLockManager.",
            builtin=True,
            allowed_tools=list(MCP_ALL_TOOLS),
            denied_tools=[],
            require_approval_tools=[],
            respect_file_locks=True,
        ),
    ]
    return {p.name: p for p in presets}


BUILTIN_MCP_RULE_PRESETS: Dict[str, McpRuleProfile] = _build_builtin_presets()
SUPPORTED_BUILTIN_MCP_RULES: Tuple[str, ...] = tuple(BUILTIN_MCP_RULE_PRESETS.keys())


def get_builtin_rule_presets() -> Dict[str, McpRuleProfile]:
    """Return fresh copies of all built-in MCP rule presets."""
    return {k: McpRuleProfile.from_dict(v.to_dict()) for k, v in BUILTIN_MCP_RULE_PRESETS.items()}


def list_all_rule_profiles(
    custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
) -> Dict[str, McpRuleProfile]:
    """Merge built-in presets with user-defined custom rules (built-ins always take precedence)."""
    merged = get_builtin_rule_presets()
    for name, rule in (custom_rules or {}).items():
        key = normalize_identifier(name, fallback="custom_rule").lower()
        if key in BUILTIN_MCP_RULE_PRESETS:
            continue
        prof = rule if isinstance(rule, McpRuleProfile) else McpRuleProfile.from_dict(rule)
        prof.builtin = False
        prof.name = key
        merged[key] = prof
    return merged


def resolve_rule_profile(
    rule_name: str,
    custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
    *,
    fallback_read_only: bool = False,
) -> McpRuleProfile:
    """Resolve a rule name against built-in presets and optional custom rules."""
    key = normalize_identifier(rule_name or DEFAULT_MCP_RULE_NAME, fallback=DEFAULT_MCP_RULE_NAME).lower()
    if key in BUILTIN_MCP_RULE_PRESETS:
        return McpRuleProfile.from_dict(BUILTIN_MCP_RULE_PRESETS[key].to_dict())
    if custom_rules:
        if key in custom_rules:
            raw = custom_rules[key]
            return raw if isinstance(raw, McpRuleProfile) else McpRuleProfile.from_dict(raw)
        for cname, raw in custom_rules.items():
            if normalize_identifier(cname).lower() == key:
                return raw if isinstance(raw, McpRuleProfile) else McpRuleProfile.from_dict(raw)
    if fallback_read_only:
        return McpRuleProfile.from_dict(BUILTIN_MCP_RULE_PRESETS[DEFAULT_MCP_RULE_NAME].to_dict())
    raise ValueError(
        f"Unknown MCP rule profile '{rule_name}'. "
        f"Available built-in presets: {', '.join(SUPPORTED_BUILTIN_MCP_RULES)}."
    )


@dataclass
class McpWorkspaceEntry:
    """Single workspace registration inside LAPO's Multi-Workspace MCP Registry."""

    alias: str
    workspace_dir: Path
    state_dir: Optional[Path] = None
    rule_name: str = DEFAULT_MCP_RULE_NAME
    enabled: bool = True
    is_default: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        if not str(self.workspace_dir or "").strip():
            raise ValueError("McpWorkspaceEntry.workspace_dir cannot be empty.")
        self.workspace_dir = Path(self.workspace_dir).expanduser().resolve()
        default_alias = normalize_identifier(self.workspace_dir.name or "workspace", fallback="workspace").lower()
        self.alias = normalize_identifier(self.alias or default_alias, fallback=default_alias).lower()
        if self.state_dir is not None and str(self.state_dir).strip():
            self.state_dir = Path(self.state_dir).expanduser().resolve()
        else:
            self.state_dir = None
        self.rule_name = normalize_identifier(self.rule_name or DEFAULT_MCP_RULE_NAME, fallback=DEFAULT_MCP_RULE_NAME).lower()
        self.enabled = bool(self.enabled)
        self.is_default = bool(self.is_default)
        self.description = str(self.description or "").strip()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alias": self.alias,
            "workspace_dir": str(self.workspace_dir),
            "state_dir": str(self.state_dir) if self.state_dir else None,
            "rule_name": self.rule_name,
            "enabled": self.enabled,
            "is_default": self.is_default,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "McpWorkspaceEntry":
        if not isinstance(data, dict):
            raise ValueError("McpWorkspaceEntry data must be a dict.")
        raw_ws = data.get("workspace_dir")
        if not raw_ws:
            raise ValueError("McpWorkspaceEntry missing required 'workspace_dir'.")
        raw_st = data.get("state_dir")
        return cls(
            alias=str(data.get("alias") or ""),
            workspace_dir=Path(raw_ws),
            state_dir=Path(raw_st) if raw_st else None,
            rule_name=str(data.get("rule_name") or DEFAULT_MCP_RULE_NAME),
            enabled=bool(data.get("enabled", True)),
            is_default=bool(data.get("is_default", False)),
            description=str(data.get("description") or ""),
        )