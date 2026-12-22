"""
Multi-Workspace Registry & Hot-Reload loader for LAPO v1.6.0 MCP Server.

Manages multiple named LAPO workspaces inside a single MCP server process, each bound to
its own built-in or custom `McpRuleProfile`. When backed by `mcp_registry.json`, changes
saved from the GUI are picked up automatically on mtime change without restarting the server.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Sequence, Tuple

from lapo.mcp.identities import McpPrincipal, get_current_mcp_principal
from lapo.mcp.policies import (
    DEFAULT_MCP_RULE_NAME,
    MCP_WRITE_TOOLS,
    McpRuleProfile,
    McpWorkspaceEntry,
    list_all_rule_profiles,
    normalize_identifier,
    resolve_rule_profile,
)
from lapo.models import atomic_write_json
from lapo.review.journal import shared_interprocess_lock

if TYPE_CHECKING:
    from lapo.mcp.service import LapoMcpService


class RegistryConflictError(RuntimeError):
    """Raised when a CAS registry write detects a concurrent modification."""

    def __init__(self, expected_revision: str, current_revision: str) -> None:
        super().__init__(
            f"MCP registry conflict: expected revision '{expected_revision}', "
            f"but disk currently has '{current_revision}'."
        )
        self.expected_revision = expected_revision
        self.current_revision = current_revision


def registry_lock_path(registry_path: Path) -> Path:
    target = Path(registry_path).expanduser().resolve()
    return target.parent / f".{target.name}.lock"


def _safe_load_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def compute_registry_revision(
    *,
    workspaces: Sequence[McpWorkspaceEntry | Dict[str, Any]],
    custom_rules: Optional[Dict[str, McpRuleProfile | Dict[str, Any]]] = None,
    default_workspace_alias: Optional[str] = None,
    default_rule: str = DEFAULT_MCP_RULE_NAME,
) -> str:
    """Compute a deterministic SHA-256 content revision for registry CAS & reconciliation."""
    canonical = {
        "default_rule": normalize_identifier(default_rule, fallback=DEFAULT_MCP_RULE_NAME).lower(),
        "default_workspace": (
            normalize_identifier(default_workspace_alias, fallback="").lower()
            if default_workspace_alias
            else None
        ),
        "custom_rules": {
            k: (v.to_dict() if isinstance(v, McpRuleProfile) else McpRuleProfile.from_dict(v).to_dict())
            for k, v in sorted((custom_rules or {}).items())
        },
        "workspaces": sorted(
            [
                (w.to_dict() if isinstance(w, McpWorkspaceEntry) else McpWorkspaceEntry.from_dict(w).to_dict())
                for w in (workspaces or [])
            ],
            key=lambda item: str(item.get("alias") or ""),
        ),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return f"reg_{hashlib.sha256(blob).hexdigest()[:16]}"


def _parse_registry_payload(raw: Dict[str, Any]) -> Dict[str, Any]:
    parsed_rules: Dict[str, McpRuleProfile] = {}
    raw_rules = raw.get("custom_rules")
    if isinstance(raw_rules, dict):
        for _k, v in raw_rules.items():
            try:
                prof = McpRuleProfile.from_dict(v)
                parsed_rules[prof.name] = prof
            except Exception:
                continue

    parsed_ws: List[McpWorkspaceEntry] = []
    raw_ws = raw.get("workspaces")
    if isinstance(raw_ws, list):
        for item in raw_ws:
            try:
                parsed_ws.append(McpWorkspaceEntry.from_dict(item))
            except Exception:
                continue

    def_rule = normalize_identifier(str(raw.get("default_rule") or DEFAULT_MCP_RULE_NAME), fallback=DEFAULT_MCP_RULE_NAME).lower()
    raw_def_ws = raw.get("default_workspace")
    def_ws = (
        normalize_identifier(raw_def_ws, fallback="").lower()
        if isinstance(raw_def_ws, str) and raw_def_ws.strip()
        else None
    )
    rev = str(raw.get("registry_revision") or "").strip() or compute_registry_revision(
        workspaces=parsed_ws,
        custom_rules=parsed_rules,
        default_workspace_alias=def_ws,
        default_rule=def_rule,
    )
    return {
        "exists": True,
        "workspaces": parsed_ws,
        "custom_rules": parsed_rules,
        "default_workspace": def_ws,
        "default_rule": def_rule,
        "registry_revision": rev,
    }


def read_mcp_registry_snapshot(registry_path: Path) -> Dict[str, Any]:
    """Read `mcp_registry.json` safely under an inter-process lock, returning entries & revision."""
    target = Path(registry_path).expanduser().resolve()
    if not target.is_file():
        return {
            "exists": False,
            "workspaces": [],
            "custom_rules": {},
            "default_workspace": None,
            "default_rule": DEFAULT_MCP_RULE_NAME,
            "registry_revision": compute_registry_revision(workspaces=[]),
        }
    target.parent.mkdir(parents=True, exist_ok=True)
    with shared_interprocess_lock(registry_lock_path(target)):
        raw = _safe_load_json(target)
        if not isinstance(raw, dict):
            return {
                "exists": False,
                "workspaces": [],
                "custom_rules": {},
                "default_workspace": None,
                "default_rule": DEFAULT_MCP_RULE_NAME,
                "registry_revision": compute_registry_revision(workspaces=[]),
            }
        return _parse_registry_payload(raw)


def save_mcp_registry_file(
    registry_path: Path,
    *,
    workspaces: Sequence[McpWorkspaceEntry],
    custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
    default_rule: str = DEFAULT_MCP_RULE_NAME,
    default_workspace_alias: Optional[str] = None,
    expected_revision: Optional[str] = None,
) -> Path:
    """Atomically write `mcp_registry.json` under an inter-process lock with optional CAS check."""
    target = Path(registry_path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    with shared_interprocess_lock(registry_lock_path(target)):
        if expected_revision is not None and target.is_file():
            raw_cur = _safe_load_json(target)
            if isinstance(raw_cur, dict):
                cur_rev = _parse_registry_payload(raw_cur)["registry_revision"]
                if cur_rev != str(expected_revision).strip():
                    raise RegistryConflictError(str(expected_revision).strip(), cur_rev)

        clean_def_rule = normalize_identifier(default_rule, fallback=DEFAULT_MCP_RULE_NAME).lower()
        clean_def_ws = (
            normalize_identifier(default_workspace_alias, fallback="").lower()
            if default_workspace_alias
            else None
        )
        new_rev = compute_registry_revision(
            workspaces=workspaces,
            custom_rules=custom_rules,
            default_workspace_alias=clean_def_ws,
            default_rule=clean_def_rule,
        )
        payload = {
            "schema_version": 1,
            "registry_revision": new_rev,
            "default_rule": clean_def_rule,
            "default_workspace": clean_def_ws,
            "custom_rules": {
                k: (v.to_dict() if isinstance(v, McpRuleProfile) else McpRuleProfile.from_dict(v).to_dict())
                for k, v in (custom_rules or {}).items()
            },
            "workspaces": [
                (w.to_dict() if isinstance(w, McpWorkspaceEntry) else McpWorkspaceEntry.from_dict(w).to_dict())
                for w in (workspaces or [])
            ],
        }
        atomic_write_json(target, payload)
    return target


class MultiWorkspaceMcpRegistry:
    """
    Thread-safe registry resolving workspace aliases to `(McpWorkspaceEntry, McpRuleProfile, LapoMcpService)`.
    Supports both static in-memory setup (CLI/tests) and live file-backed hot-reload (`mcp_registry.json`).
    """

    def __init__(
        self,
        *,
        primary_workspace: Optional[str | Path] = None,
        primary_state_dir: Optional[str | Path] = None,
        primary_config_path: Optional[str | Path] = None,
        primary_rule: Optional[str] = None,
        allow_checks: bool = True,
        transport: str = "stdio",
        auth_enabled: bool = False,
        registry_path: Optional[str | Path] = None,
        workspaces: Optional[Sequence[McpWorkspaceEntry]] = None,
        custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
        enforce_remote_cas: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self.transport = str(transport or "stdio")
        self.auth_enabled = bool(auth_enabled)
        self.allow_checks = bool(allow_checks)
        self.enforce_remote_cas = bool(enforce_remote_cas)
        self.primary_config_path = (
            Path(primary_config_path).expanduser().resolve() if primary_config_path else None
        )
        self.registry_path = Path(registry_path).expanduser().resolve() if registry_path else None
        self._last_mtime_ns: Optional[int] = None

        self._fallback_primary: Optional[McpWorkspaceEntry] = None
        if primary_workspace is not None and str(primary_workspace).strip():
            ws_path = Path(primary_workspace).expanduser().resolve()
            if not ws_path.is_dir():
                raise ValueError(f"Primary workspace directory does not exist: {ws_path}")
            inferred_rule = primary_rule or ("read_only_plus_checks" if allow_checks else "read_only")
            self._fallback_primary = McpWorkspaceEntry(
                alias=normalize_identifier(ws_path.name or "default", fallback="default").lower(),
                workspace_dir=ws_path,
                state_dir=Path(primary_state_dir).expanduser().resolve() if primary_state_dir else None,
                rule_name=inferred_rule,
                enabled=True,
                is_default=True,
                description="Primary LAPO workspace",
            )

        self._custom_rules: Dict[str, McpRuleProfile] = {}
        self._entries: Dict[str, McpWorkspaceEntry] = {}
        self._default_alias: Optional[str] = None

        if self.registry_path is not None and self.registry_path.is_file():
            self._reload_from_disk_locked(force=True)
        else:
            self._load_in_memory_locked(workspaces=workspaces, custom_rules=custom_rules)

        if not self._entries:
            raise ValueError(
                "MultiWorkspaceMcpRegistry requires at least one valid workspace "
                "(pass --workspace or a populated --registry file)."
            )

    def _load_in_memory_locked(
        self,
        *,
        workspaces: Optional[Sequence[McpWorkspaceEntry]] = None,
        custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
    ) -> None:
        rules: Dict[str, McpRuleProfile] = {}
        for k, v in (custom_rules or {}).items():
            prof = v if isinstance(v, McpRuleProfile) else McpRuleProfile.from_dict(v)
            rules[prof.name] = prof
        self._custom_rules = rules

        entries: Dict[str, McpWorkspaceEntry] = {}
        default_alias: Optional[str] = None
        for item in workspaces or ():
            e = item if isinstance(item, McpWorkspaceEntry) else McpWorkspaceEntry.from_dict(item)
            entries[e.alias] = e
            if e.is_default and e.enabled and default_alias is None:
                default_alias = e.alias

        if self._fallback_primary is not None:
            existing_by_path = {str(e.workspace_dir).lower(): e.alias for e in entries.values()}
            p_key = str(self._fallback_primary.workspace_dir).lower()
            if p_key not in existing_by_path:
                alias = self._fallback_primary.alias
                if alias in entries:
                    alias = f"{alias}_primary"
                    self._fallback_primary.alias = alias
                entries[alias] = self._fallback_primary
                if default_alias is None:
                    default_alias = alias
            elif default_alias is None:
                default_alias = existing_by_path[p_key]

        if default_alias is None:
            for e in entries.values():
                if e.enabled:
                    default_alias = e.alias
                    break
        if default_alias is None and entries:
            default_alias = next(iter(entries.keys()))

        self._entries = entries
        self._default_alias = default_alias
        self._registry_revision = compute_registry_revision(
            workspaces=list(entries.values()),
            custom_rules=self._custom_rules,
            default_workspace_alias=self._default_alias,
        )

    @contextlib.contextmanager
    def _disk_transaction(self) -> Iterator[None]:
        if self.registry_path is None:
            yield
            return
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        with shared_interprocess_lock(registry_lock_path(self.registry_path)):
            yield

    @property
    def registry_revision(self) -> str:
        with self._lock:
            self._reload_from_disk_locked(force=False)
            return str(getattr(self, "_registry_revision", "") or compute_registry_revision(
                workspaces=list(self._entries.values()),
                custom_rules=self._custom_rules,
                default_workspace_alias=self._default_alias,
            ))

    def _reload_from_disk_locked(self, *, force: bool = False) -> None:
        if self.registry_path is None:
            return
        if not self.registry_path.is_file():
            if not self._entries and self._fallback_primary is not None:
                self._load_in_memory_locked()
            return
        try:
            st = self.registry_path.stat()
            mtime_ns = st.st_mtime_ns
        except OSError:
            return
        if not force and self._last_mtime_ns == mtime_ns:
            return

        raw = _safe_load_json(self.registry_path)
        if not isinstance(raw, dict):
            return

        parsed = _parse_registry_payload(raw)
        self._load_in_memory_locked(workspaces=parsed["workspaces"], custom_rules=parsed["custom_rules"])
        explicit_def = parsed.get("default_workspace")
        if isinstance(explicit_def, str) and explicit_def.strip():
            key = normalize_identifier(explicit_def).lower()
            if key in self._entries and self._entries[key].enabled:
                self._default_alias = key
        self._registry_revision = compute_registry_revision(
            workspaces=list(self._entries.values()),
            custom_rules=self._custom_rules,
            default_workspace_alias=self._default_alias,
        )
        self._last_mtime_ns = mtime_ns

    def reload_if_changed(self) -> None:
        with self._lock:
            self._reload_from_disk_locked(force=False)

    def all_rules(self) -> Dict[str, McpRuleProfile]:
        with self._lock:
            self._reload_from_disk_locked(force=False)
            return list_all_rule_profiles(self._custom_rules)

    def list_workspaces(self, *, principal: Optional[McpPrincipal] = None) -> Dict[str, Any]:
        eff_principal = principal if principal is not None else get_current_mcp_principal()
        with self._lock:
            self._reload_from_disk_locked(force=False)
            primary_alias: Optional[str] = None
            if self._fallback_primary is not None:
                primary_path = os.path.normcase(os.path.normpath(str(self._fallback_primary.workspace_dir)))
                primary_alias = next(
                    (
                        alias for alias, entry in self._entries.items()
                        if entry.enabled
                        and os.path.normcase(os.path.normpath(str(entry.workspace_dir))) == primary_path
                    ),
                    None,
                )
            items: List[Dict[str, Any]] = []
            for alias, entry in self._entries.items():
                if eff_principal is not None and not eff_principal.can_access_workspace(alias):
                    continue
                rule = resolve_rule_profile(entry.rule_name, self._custom_rules, fallback_read_only=True)
                eff_tools = rule.effective_allowed_tools_for_principal(eff_principal)
                eff_tools_set = set(eff_tools)
                items.append(
                    {
                        "alias": alias,
                        "workspace_dir": str(entry.workspace_dir),
                        "state_dir": str(entry.state_dir) if entry.state_dir else None,
                        "exists": entry.workspace_dir.is_dir(),
                        "enabled": entry.enabled,
                        "is_default": alias == self._default_alias,
                        "is_primary": alias == primary_alias,
                        "rule_name": rule.name,
                        "rule_label": rule.label,
                        "rule_summary": rule.summary_badge(),
                        "write_tools_enabled": any(t in eff_tools_set for t in MCP_WRITE_TOOLS),
                        "checks_enabled": "lapo_run_checks" in eff_tools_set,
                        "allowed_tools": eff_tools,
                        "require_approval_tools": list(rule.require_approval_tools),
                        "description": entry.description,
                    }
                )
            visible_aliases = {it["alias"] for it in items}
            default_ws = (
                self._default_alias
                if (self._default_alias in visible_aliases)
                else (items[0]["alias"] if items else None)
            )
            rules_meta = {
                name: {
                    "label": prof.label,
                    "builtin": prof.builtin,
                    "summary": prof.summary_badge(),
                    "allowed_tools": prof.effective_allowed_tools_for_principal(eff_principal),
                    "require_approval_tools": list(prof.require_approval_tools),
                }
                for name, prof in list_all_rule_profiles(self._custom_rules).items()
            }
            primary_visible = primary_alias if primary_alias in visible_aliases else None
            default_mismatch = bool(primary_visible and default_ws and primary_visible != default_ws)
            routing_warning = (
                {
                    "code": "MCP_DEFAULT_DIFFERS_FROM_PRIMARY_WORKSPACE",
                    "message": (
                        f"MCP default workspace '{default_ws}' differs from the server's primary workspace "
                        f"'{primary_visible}'. Specify workspace='{primary_visible}' explicitly when targeting "
                        "the server's primary LAPO workspace; the configured default has not been changed."
                    ),
                    "default_workspace": default_ws,
                    "primary_workspace": primary_visible,
                    "recommended_workspace": primary_visible,
                }
                if default_mismatch
                else None
            )
            return {
                "ok": True,
                "registry_revision": self.registry_revision,
                "default_workspace": default_ws,
                "primary_workspace": primary_visible,
                "default_workspace_matches_primary": (not default_mismatch) if primary_visible else None,
                "workspace_routing_warning": routing_warning,
                "total_workspaces": len(items),
                "workspaces": items,
                "available_rules": rules_meta,
            }

    def resolve(
        self,
        workspace: Optional[str] = None,
        *,
        principal: Optional[McpPrincipal] = None,
    ) -> Tuple[McpWorkspaceEntry, McpRuleProfile, "LapoMcpService"]:
        from lapo.mcp.service import LapoMcpService

        eff_principal = principal if principal is not None else get_current_mcp_principal()
        if eff_principal is not None and not eff_principal.is_active():
            raise PermissionError(
                f"MCP identity '{eff_principal.actor_id}' is disabled, revoked, or expired."
            )

        with self._lock:
            self._reload_from_disk_locked(force=False)
            target_alias = (
                normalize_identifier(workspace, fallback="").lower()
                if workspace and str(workspace).strip()
                else self._default_alias
            )
            if not target_alias or target_alias not in self._entries:
                if eff_principal is not None and eff_principal.allowed_workspaces:
                    visible = sorted(
                        a for a in self._entries.keys() if eff_principal.can_access_workspace(a)
                    )
                else:
                    visible = sorted(self._entries.keys())
                available = ", ".join(visible) or "(none)"
                raise ValueError(
                    f"Unknown MCP workspace '{workspace}'. Available workspaces: {available}."
                )
            entry = self._entries[target_alias]
            if eff_principal is not None and not eff_principal.can_access_workspace(entry.alias):
                raise PermissionError(
                    f"MCP identity '{eff_principal.actor_id}' is not permitted to access workspace '{entry.alias}'."
                )
            if not entry.enabled:
                raise PermissionError(f"MCP workspace '{entry.alias}' is currently disabled.")
            if not entry.workspace_dir.is_dir():
                raise ValueError(f"Workspace directory for '{entry.alias}' does not exist: {entry.workspace_dir}")

            rule = resolve_rule_profile(entry.rule_name, self._custom_rules, fallback_read_only=True)
            cfg_path = (
                self.primary_config_path
                if (
                    self._fallback_primary is not None
                    and entry.workspace_dir == self._fallback_primary.workspace_dir
                )
                else None
            )
            require_cas = bool(
                self.enforce_remote_cas
                and (eff_principal is None or not eff_principal.is_legacy_token)
            )
            svc = LapoMcpService(
                entry.workspace_dir,
                config_path=cfg_path,
                state_dir=entry.state_dir,
                allow_checks=rule.is_checks_capable(),
                transport=self.transport,
                auth_enabled=self.auth_enabled,
                rule_profile=rule,
                workspace_alias=entry.alias,
                principal=eff_principal,
                require_cas_for_writes=require_cas,
            )
            return entry, rule, svc

    # ------------------------------------------------------------------
    # Live Multi-Workspace Management (Admin / IDE Operator)
    # ------------------------------------------------------------------
    def _check_expected_revision_locked(self, expected_revision: Optional[str]) -> Optional[Dict[str, Any]]:
        if expected_revision is None or not str(expected_revision).strip():
            return None
        current = str(
            getattr(self, "_registry_revision", "")
            or compute_registry_revision(
                workspaces=list(self._entries.values()),
                custom_rules=self._custom_rules,
                default_workspace_alias=self._default_alias,
            )
        )
        exp = str(expected_revision).strip()
        if current != exp:
            return {
                "ok": False,
                "status": "registry_conflict",
                "expected_revision": exp,
                "current_revision": current,
                "error": (
                    f"MCP registry changed concurrently (expected '{exp}', current '{current}'). "
                    "Reload workspace list and retry."
                ),
            }
        return None

    def _persist_registry_locked(self) -> str:
        entries_list = list(self._entries.values())
        for e in entries_list:
            e.is_default = e.alias == self._default_alias
        new_rev = compute_registry_revision(
            workspaces=entries_list,
            custom_rules=self._custom_rules,
            default_workspace_alias=self._default_alias,
        )
        self._registry_revision = new_rev
        if self.registry_path is None:
            return new_rev
        save_mcp_registry_file(
            self.registry_path,
            workspaces=entries_list,
            custom_rules=self._custom_rules,
            default_rule=DEFAULT_MCP_RULE_NAME,
            default_workspace_alias=self._default_alias,
        )
        try:
            self._last_mtime_ns = self.registry_path.stat().st_mtime_ns
        except OSError:
            pass
        return new_rev

    def add_or_update_workspace(
        self,
        workspace_dir: str | Path,
        *,
        alias: Optional[str] = None,
        rule_name: str = DEFAULT_MCP_RULE_NAME,
        enabled: bool = True,
        set_default: bool = False,
        description: str = "",
        state_dir: Optional[str | Path] = None,
        expected_revision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Register a new workspace directory or update an existing one atomically with optional CAS."""
        raw_dir = str(workspace_dir or "").strip()
        if not raw_dir:
            return {"ok": False, "status": "invalid_request", "error": "workspace_dir is required."}
        ws_path = Path(raw_dir).expanduser().resolve()
        if not ws_path.is_dir():
            return {
                "ok": False,
                "status": "not_found",
                "error": f"Workspace directory does not exist: {ws_path}",
            }

        with self._lock, self._disk_transaction():
            self._reload_from_disk_locked(force=True)
            conflict = self._check_expected_revision_locked(expected_revision)
            if conflict is not None:
                return conflict

            all_rules = list_all_rule_profiles(self._custom_rules)
            clean_rule = normalize_identifier(rule_name, fallback=DEFAULT_MCP_RULE_NAME).lower()
            if clean_rule not in all_rules:
                return {
                    "ok": False,
                    "status": "invalid_request",
                    "error": f"Unknown MCP rule profile '{rule_name}'. Available: {', '.join(sorted(all_rules.keys()))}.",
                }

            ws_key = str(ws_path).lower()
            existing_alias = next(
                (a for a, e in self._entries.items() if str(e.workspace_dir).lower() == ws_key),
                None,
            )

            if alias and str(alias).strip():
                target_alias = normalize_identifier(str(alias).strip(), fallback="workspace").lower()
            elif existing_alias is not None:
                target_alias = existing_alias
            else:
                base_alias = normalize_identifier(ws_path.name or "workspace", fallback="workspace").lower()
                target_alias = base_alias
                suffix = 2
                while target_alias in self._entries:
                    target_alias = f"{base_alias}_{suffix}"
                    suffix += 1

            if existing_alias is not None and existing_alias != target_alias:
                if target_alias in self._entries and str(self._entries[target_alias].workspace_dir).lower() != ws_key:
                    return {
                        "ok": False,
                        "status": "alias_conflict",
                        "error": f"Workspace alias '{target_alias}' is already assigned to another folder.",
                    }
                old_entry = self._entries.pop(existing_alias)
                if self._default_alias == existing_alias:
                    self._default_alias = target_alias
                if state_dir is None and old_entry.state_dir is not None:
                    state_dir = old_entry.state_dir

            resolved_state = Path(state_dir).expanduser().resolve() if state_dir else None
            entry = McpWorkspaceEntry(
                alias=target_alias,
                workspace_dir=ws_path,
                state_dir=resolved_state,
                rule_name=clean_rule,
                enabled=bool(enabled),
                is_default=bool(set_default),
                description=str(description or "").strip()[:200],
            )
            self._entries[target_alias] = entry
            if set_default or self._default_alias is None or self._default_alias not in self._entries:
                if entry.enabled:
                    self._default_alias = target_alias
            new_rev = self._persist_registry_locked()
            return {
                "ok": True,
                "status": "updated" if existing_alias is not None else "registered",
                "workspace": entry.to_dict(),
                "default_workspace": self._default_alias,
                "total_workspaces": len(self._entries),
                "registry_revision": new_rev,
            }

    def update_workspace_by_alias(
        self,
        alias: str,
        *,
        rule_name: Optional[str] = None,
        enabled: Optional[bool] = None,
        set_default: Optional[bool] = None,
        description: Optional[str] = None,
        expected_revision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Update rule/enabled/default/description for an existing workspace alias atomically with optional CAS."""
        key = normalize_identifier(alias, fallback="").lower()
        with self._lock, self._disk_transaction():
            self._reload_from_disk_locked(force=True)
            conflict = self._check_expected_revision_locked(expected_revision)
            if conflict is not None:
                return conflict

            if not key or key not in self._entries:
                return {"ok": False, "status": "not_found", "error": f"Unknown workspace alias '{alias}'."}
            entry = self._entries[key]
            prev_default = self._default_alias
            if rule_name is not None:
                all_rules = list_all_rule_profiles(self._custom_rules)
                clean_rule = normalize_identifier(rule_name, fallback=DEFAULT_MCP_RULE_NAME).lower()
                if clean_rule not in all_rules:
                    return {
                        "ok": False,
                        "status": "invalid_request",
                        "error": f"Unknown MCP rule profile '{rule_name}'.",
                    }
                entry.rule_name = clean_rule
            if enabled is not None:
                if not enabled and len([e for e in self._entries.values() if e.enabled]) <= 1 and entry.enabled:
                    return {
                        "ok": False,
                        "status": "cannot_disable_last",
                        "error": "At least one workspace must remain enabled.",
                    }
                entry.enabled = bool(enabled)
            if description is not None:
                entry.description = str(description).strip()[:200]
            if set_default:
                if not entry.enabled:
                    return {
                        "ok": False,
                        "status": "invalid_request",
                        "error": "Cannot set a disabled workspace as default.",
                    }
                self._default_alias = key
            elif self._default_alias == key and not entry.enabled:
                self._default_alias = next((a for a, e in self._entries.items() if e.enabled), key)
            new_rev = self._persist_registry_locked()
            return {
                "ok": True,
                "status": "updated",
                "workspace": entry.to_dict(),
                "default_workspace": self._default_alias,
                "default_changed": prev_default != self._default_alias,
                "registry_revision": new_rev,
            }

    def remove_workspace(
        self,
        alias: str,
        *,
        expected_revision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Remove a workspace from the registry atomically with optional CAS (refuses to delete last)."""
        key = normalize_identifier(alias, fallback="").lower()
        with self._lock, self._disk_transaction():
            self._reload_from_disk_locked(force=True)
            conflict = self._check_expected_revision_locked(expected_revision)
            if conflict is not None:
                return conflict

            if not key or key not in self._entries:
                return {"ok": False, "status": "not_found", "error": f"Unknown workspace alias '{alias}'."}
            if len(self._entries) <= 1:
                return {
                    "ok": False,
                    "status": "cannot_remove_last",
                    "error": "Cannot remove the last registered workspace.",
                }
            removed = self._entries.pop(key)
            if self._default_alias == key:
                self._default_alias = next(
                    (a for a, e in self._entries.items() if e.enabled),
                    next(iter(self._entries.keys())),
                )
            new_rev = self._persist_registry_locked()
            return {
                "ok": True,
                "status": "removed",
                "removed_alias": removed.alias,
                "default_workspace": self._default_alias,
                "total_workspaces": len(self._entries),
                "registry_revision": new_rev,
            }