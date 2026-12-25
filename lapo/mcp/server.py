"""
LAPO v1.6.0 Official MCP Server (Local STDIO + Remote Streamable HTTP, Official Python SDK v2).

Supports Multi-Workspace routing (`workspace` parameter + `lapo_list_workspaces`) and
per-workspace built-in/custom access rules with live hot-reload from `mcp_registry.json`.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import lapo
from lapo.mcp.credentials import CredentialStore, get_default_credential_vault_path
from lapo.mcp.events_stream import ActivitySseRouter
from lapo.mcp.firewall_helper import check_port_available, validate_tcp_port
from lapo.mcp.http_auth import BearerTokenAuthMiddleware, generate_bearer_token, is_loopback_host
from lapo.mcp.identities import (
    BUILTIN_IDENTITY_TEMPLATES,
    McpIdentityRegistry,
    McpPrincipal,
    SUPPORTED_MCP_ROLES,
    get_current_mcp_principal,
    make_builtin_principal,
)
from lapo.mcp.policies import McpRuleProfile, McpWorkspaceEntry, evaluate_workspace_manage_access
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.mcp.service import LAPO_MCP_CONTRACT_VERSION, LapoMcpService


def _configure_stderr_logging(level_name: str = "WARNING") -> None:
    level = getattr(logging, str(level_name).upper(), logging.WARNING)
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format="[LAPO-MCP %(levelname)s] %(message)s",
        force=True,
    )


def _normalize_host_entry(raw: str) -> str:
    s = str(raw or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].strip()
    return s


def build_transport_security(
    *,
    host: str = "127.0.0.1",
    allowed_hosts: Sequence[str] = (),
    allowed_origins: Sequence[str] = (),
):
    """Build MCP SDK v2 TransportSecuritySettings safe for local + reverse-proxy DDNS."""
    from mcp.server.transport_security import TransportSecuritySettings

    hosts: List[str] = [
        "127.0.0.1:*",
        "127.0.0.1",
        "localhost:*",
        "localhost",
        "[::1]:*",
        "[::1]",
    ]
    origins: List[str] = [
        "http://127.0.0.1:*",
        "https://127.0.0.1:*",
        "http://localhost:*",
        "https://localhost:*",
        "http://[::1]:*",
        "https://[::1]:*",
    ]

    def _add_unique(bucket: List[str], val: str) -> None:
        if val and val not in bucket:
            bucket.append(val)

    bind_host = _normalize_host_entry(host)
    if bind_host and bind_host not in ("0.0.0.0", "::"):
        _add_unique(hosts, bind_host)
        if ":" not in bind_host:
            _add_unique(hosts, f"{bind_host}:*")
            _add_unique(origins, f"http://{bind_host}:*")
            _add_unique(origins, f"https://{bind_host}:*")
            _add_unique(origins, f"http://{bind_host}")
            _add_unique(origins, f"https://{bind_host}")

    for raw_h in allowed_hosts:
        h = _normalize_host_entry(raw_h)
        if not h:
            continue
        _add_unique(hosts, h)
        if ":" not in h:
            _add_unique(hosts, f"{h}:*")
            _add_unique(origins, f"https://{h}")
            _add_unique(origins, f"https://{h}:*")
            _add_unique(origins, f"http://{h}")
            _add_unique(origins, f"http://{h}:*")
        else:
            _add_unique(origins, f"https://{h}")
            _add_unique(origins, f"http://{h}")

    for raw_o in allowed_origins:
        o = str(raw_o or "").strip().rstrip("/")
        if o:
            _add_unique(origins, o)

    fields = getattr(TransportSecuritySettings, "model_fields", {})
    kwargs: Dict[str, Any] = {}
    if "enable_dns_rebinding_protection" in fields:
        kwargs["enable_dns_rebinding_protection"] = True
    if "allowed_hosts" in fields:
        kwargs["allowed_hosts"] = hosts
    if "allowed_origins" in fields:
        kwargs["allowed_origins"] = origins
    return TransportSecuritySettings(**kwargs)


def build_mcp_server(
    workspace_dir: Optional[str | Path] = None,
    *,
    config_path: Optional[str | Path] = None,
    state_dir: Optional[str | Path] = None,
    allow_checks: bool = True,
    log_level: str = "WARNING",
    transport: str = "stdio",
    auth_enabled: bool = False,
    registry_path: Optional[str | Path] = None,
    primary_rule: Optional[str] = None,
    workspaces: Optional[Sequence[McpWorkspaceEntry]] = None,
    custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
    identity_registry: Optional[McpIdentityRegistry] = None,
    default_principal: Optional[McpPrincipal] = None,
    enable_control_tools: bool = False,
    enforce_remote_cas: bool = False,
):
    """Construct a configured `mcp.server.MCPServer` backed by `MultiWorkspaceMcpRegistry`."""
    try:
        from mcp.server import MCPServer
        from mcp.types import ToolAnnotations
    except ImportError as exc:
        raise RuntimeError(
            "Official MCP Python SDK v2 (`mcp>=2.0.0`, Python 3.11+) is not installed in this interpreter. "
            "Run LAPO MCP Server using `.venv_mcp` (see tools/mcp_server/requirements.txt)."
        ) from exc

    registry = MultiWorkspaceMcpRegistry(
        primary_workspace=workspace_dir,
        primary_state_dir=state_dir,
        primary_config_path=config_path,
        primary_rule=primary_rule,
        allow_checks=allow_checks,
        transport=transport,
        auth_enabled=auth_enabled,
        registry_path=registry_path,
        workspaces=workspaces,
        custom_rules=custom_rules,
        enforce_remote_cas=enforce_remote_cas,
    )

    def _active_principal() -> Optional[McpPrincipal]:
        return get_current_mcp_principal() or default_principal

    def _with_workspace(
        workspace: Optional[str],
        action: Callable[[LapoMcpService], Dict[str, Any]],
    ) -> Dict[str, Any]:
        principal = _active_principal()
        try:
            _, _, svc = registry.resolve(workspace, principal=principal)
        except (ValueError, PermissionError) as err:
            return {"ok": False, "status": "workspace_error", "workspace": workspace, "error": str(err)}
        return action(svc)

    def _with_project(
        project_id: str,
        action: Callable[[LapoMcpService], Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Resolve public project IDs only to already-authorized registered workspaces."""
        principal = _active_principal()
        requested = str(project_id or "").strip()
        if not requested or "/" in requested or "\\" in requested or requested in (".", ".."):
            return {"ok": False, "status": "project_not_found", "error": "Invalid project_id."}
        visible = registry.list_workspaces(principal=principal)
        matches = []
        for item in visible.get("workspaces") or []:
            alias = str(item.get("alias") or "")
            workspace_name = Path(str(item.get("workspace_dir") or "")).name
            if requested in (alias, workspace_name):
                matches.append(alias)
        if len(matches) != 1:
            return {
                "ok": False,
                "status": "project_not_found" if not matches else "project_ambiguous",
                "error": "Project is not visible to this identity or does not resolve uniquely.",
            }
        try:
            _, _, svc = registry.resolve(matches[0], principal=principal)
        except (ValueError, PermissionError) as err:
            return {"ok": False, "status": "project_not_found", "error": str(err)}
        return action(svc)

    def _with_review_project(
        project_id: str,
        action: Callable[[LapoMcpService], Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Resolve a visible project and enforce the authenticated Phase 3 observer policy."""
        def _guarded(svc: LapoMcpService) -> Dict[str, Any]:
            access = svc.authorize_review_resource()
            if not access.get("ok"):
                return access
            return action(svc)

        return _with_project(project_id, _guarded)

    ro_annotations = ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
    checks_annotations = ToolAnnotations(
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    )
    write_annotations = ToolAnnotations(
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=False,
    )
    review_write_annotations = ToolAnnotations(
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )

    server = MCPServer(
        name="lapo-mcp-server",
        title="LAPO MCP Server",
        description=(
            "Multi-Workspace MCP gateway to LAPO Core project state, locks, confined workspace "
            "reads/writes, reports, usage, and phase-configured verification checks."
        ),
        version=lapo.__version__,
        instructions=(
            "LAPO Core remains the authoritative source of truth for phase status, file locks, "
            "workspace security policies, and verification checks. "
            "Call `lapo_list_workspaces` to discover registered workspaces and their active access rules. "
            "Pass the optional `workspace` alias parameter to target a specific workspace (omit for default). "
            "Write and check tools are governed strictly by each workspace's MCP rule profile."
        ),
        log_level=log_level.upper(),
    )

    @server.tool(
        name="lapo_get_capabilities",
        title="Get LAPO MCP Contract & Capabilities",
        description=(
            "Return the versioned LAPO MCP contract (`lapo_contract`), server feature flags, "
            "authenticated actor role/scope, and effective allowed tools for the target workspace."
        ),
        annotations=ro_annotations,
    )
    def lapo_get_capabilities(workspace: Optional[str] = None) -> Dict[str, Any]:
        principal = _active_principal()
        if workspace is not None and str(workspace).strip():
            return _with_workspace(workspace, lambda svc: svc.get_capabilities())
        try:
            _, _, svc = registry.resolve(None, principal=principal)
            return svc.get_capabilities()
        except (ValueError, PermissionError):
            visible = registry.list_workspaces(principal=principal)
            ws_items = visible.get("workspaces") or []
            if ws_items:
                first_alias = ws_items[0].get("alias")
                if first_alias:
                    try:
                        _, _, svc = registry.resolve(first_alias, principal=principal)
                        return svc.get_capabilities()
                    except (ValueError, PermissionError):
                        pass
            return {
                "ok": True,
                "lapo_contract": LAPO_MCP_CONTRACT_VERSION,
                "lapo_version": lapo.__version__,
                "server_name": "lapo-mcp-server",
                "workspace_alias": None,
                "transport": transport,
                "auth_enabled": auth_enabled,
                "rule_name": None,
                "actor": principal.to_safe_dict() if principal is not None else None,
                "effective_allowed_tools": ["lapo_get_capabilities", "lapo_list_workspaces"],
                "write_tools_enabled": False,
                "checks_enabled": False,
                "capabilities": {
                    "multi_workspace": True,
                    "multi_identity_auth": True,
                    "observer_hard_guardrails": True,
                    "encrypted_credential_vault": True,
                    "activity_journal": False,
                    "review_room": False,
                    "live_request_bridge": False,
                    "mcp_resources": False,
                },
            }

    @server.tool(
        name="lapo_list_workspaces",
        title="List Registered LAPO Workspaces & Rules",
        description=(
            "List all registered LAPO workspaces, default workspace alias, active MCP access rule "
            "per workspace, and available built-in/custom rule profiles."
        ),
        annotations=ro_annotations,
    )
    def lapo_list_workspaces() -> Dict[str, Any]:
        return registry.list_workspaces(principal=_active_principal())

    @server.tool(
        name="lapo_get_status",
        title="Get LAPO Project Status",
        description=(
            "Return overall LAPO workspace status, active phase, session/resume state, lock counts, "
            "backup summary, and active MCP policy. Pass `workspace` alias to query a specific workspace."
        ),
        annotations=ro_annotations,
    )
    def lapo_get_status(workspace: Optional[str] = None) -> Dict[str, Any]:
        return _with_workspace(workspace, lambda svc: svc.get_status())

    @server.tool(
        name="lapo_get_phase_plan",
        title="Get LAPO Phase Plan",
        description="Return the LAPO phase execution plan (phases, active phase, verification commands, and status).",
        annotations=ro_annotations,
    )
    def lapo_get_phase_plan(
        include_prompts: bool = True,
        include_verification_history: bool = False,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.get_phase_plan(
                include_prompts=include_prompts,
                include_verification_history=include_verification_history,
            ),
        )

    @server.tool(
        name="lapo_list_locks",
        title="List LAPO File Locks",
        description="List currently locked files and repair queue entries managed by FileLockManager; optionally verify lock integrity hashes.",
        annotations=ro_annotations,
    )
    def lapo_list_locks(
        verify_integrity: bool = False,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.list_locks(verify_integrity=verify_integrity),
        )

    @server.tool(
        name="lapo_list_files",
        title="List Allowed Workspace Files",
        description="List allowed files and directories inside the LAPO workspace under WorkspaceTools security confinement.",
        annotations=ro_annotations,
    )
    def lapo_list_files(
        path: str = ".",
        recursive: bool = False,
        max_entries: int = 200,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.list_files(path=path, recursive=recursive, max_entries=max_entries),
        )

    @server.tool(
        name="lapo_read_file",
        title="Read Workspace File (Access Controlled)",
        description="Read a workspace file with line numbers under LAPO WorkspaceTools path-confinement and symlink protection.",
        annotations=ro_annotations,
    )
    def lapo_read_file(
        path: str,
        start_line: Optional[int] = None,
        end_line: Optional[int] = None,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.read_file(path=path, start_line=start_line, end_line=end_line),
        )

    @server.tool(
        name="lapo_get_report",
        title="Get LAPO Execution Report",
        description="List or read execution reports stored inside LAPO's state reports directory (default: final_report.json).",
        annotations=ro_annotations,
    )
    def lapo_get_report(
        report_name: str = "final_report.json",
        list_only: bool = False,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.get_report(report_name=report_name, list_only=list_only),
        )

    @server.tool(
        name="lapo_get_usage",
        title="Get LAPO Token Usage & Run Stats",
        description="Read token consumption, reasoning tokens, request counts, and telemetry from LAPO's usage.json.",
        annotations=ro_annotations,
    )
    def lapo_get_usage(workspace: Optional[str] = None) -> Dict[str, Any]:
        return _with_workspace(workspace, lambda svc: svc.get_usage())

    @server.tool(
        name="lapo_run_checks",
        title="Run Phase-Configured Verification Checks",
        description=(
            "Execute ONLY the verification checks defined for the active or specified phase via "
            "LAPO VerificationManager (never runs arbitrary commands)."
        ),
        annotations=checks_annotations,
    )
    def lapo_run_checks(
        phase_id: Optional[int] = None,
        force_rerun: bool = False,
        approved: bool = False,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.run_checks(
                phase_id=phase_id,
                force_rerun=force_rerun,
                approved=approved,
            ),
        )

    @server.tool(
        name="lapo_write_file",
        title="Write Workspace File (Rule-Governed)",
        description=(
            "Atomically create or overwrite a file inside the target LAPO workspace. "
            "Requires a workspace MCP rule that enables `lapo_write_file`, and enforces path confinement, "
            "glob rules, sensitive-file guards, and FileLockManager."
        ),
        annotations=write_annotations,
    )
    def lapo_write_file(
        path: str,
        content: str,
        approved: bool = False,
        expected_sha256: Optional[str] = None,
        expected_revision_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.write_file(
                path=path,
                content=content,
                approved=approved,
                expected_sha256=expected_sha256,
                expected_revision_id=expected_revision_id,
                idempotency_key=idempotency_key,
            ),
        )

    @server.tool(
        name="lapo_patch_file",
        title="Patch Workspace File (Rule-Governed)",
        description=(
            "Apply an exact text replacement inside a target workspace file. "
            "Requires a workspace MCP rule that enables `lapo_patch_file`, and enforces path confinement, "
            "glob rules, sensitive-file guards, and FileLockManager."
        ),
        annotations=write_annotations,
    )
    def lapo_patch_file(
        path: str,
        old_text: str,
        new_text: str,
        replace_all: bool = False,
        approved: bool = False,
        expected_sha256: Optional[str] = None,
        expected_revision_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.patch_file(
                path=path,
                old_text=old_text,
                new_text=new_text,
                replace_all=replace_all,
                approved=approved,
                expected_sha256=expected_sha256,
                expected_revision_id=expected_revision_id,
                idempotency_key=idempotency_key,
            ),
        )

    @server.tool(
        name="lapo_delete_file",
        title="Delete Workspace File (Rule-Governed)",
        description=(
            "Delete a single file inside the target LAPO workspace (directories cannot be deleted). "
            "Requires a workspace MCP rule that enables `lapo_delete_file` and respects FileLockManager."
        ),
        annotations=write_annotations,
    )
    def lapo_delete_file(
        path: str,
        approved: bool = False,
        expected_sha256: Optional[str] = None,
        expected_revision_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        workspace: Optional[str] = None,
    ) -> Dict[str, Any]:
        return _with_workspace(
            workspace,
            lambda svc: svc.delete_file(
                path=path,
                approved=approved,
                expected_sha256=expected_sha256,
                expected_revision_id=expected_revision_id,
                idempotency_key=idempotency_key,
            ),
        )

    registered_review_identity = bool(
        identity_registry is not None
        and any(
            item.get("active")
            and item.get("role") in ("observer", "admin")
            and "observe_project" in (item.get("permissions") or [])
            for item in identity_registry.list_identities()
        )
    )
    review_surface_enabled = bool(
        registered_review_identity
        or (
            default_principal is not None
            and default_principal.is_active()
            and default_principal.role in ("observer", "admin")
            and default_principal.has_permission("observe_project")
        )
    )
    if review_surface_enabled:
        # ------------------------------------------------------------------
        # Phase 3 — Observer review tools (all authorization is server-side)
        # ------------------------------------------------------------------
        @server.tool(
            name="lapo_get_activity",
            title="Read Observer-Safe LAPO Activity",
            description="Read durable, redacted activity events after a sequence cursor. Only the authenticated observer's project/run scope and permitted event classes are returned.",
            annotations=ro_annotations,
        )
        def lapo_get_activity(
            after_seq: int = 0,
            limit: int = 100,
            phase_id: Optional[int] = None,
            event_types: Optional[List[str]] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.get_activity(
                    after_seq=after_seq,
                    limit=limit,
                    phase_id=phase_id,
                    event_types=event_types,
                ),
            )

        @server.tool(
            name="lapo_get_file_revision",
            title="Read a Committed File Revision",
            description="Read a journaled file revision by immutable revision ID. Observer policy, sensitive-file filters, and SHA-256 integrity are enforced by LAPO.",
            annotations=ro_annotations,
        )
        def lapo_get_file_revision(
            file_revision_id: str,
            start_line: Optional[int] = None,
            end_line: Optional[int] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.get_file_revision(
                    file_revision_id,
                    start_line=start_line,
                    end_line=end_line,
                ),
            )

        @server.tool(
            name="lapo_get_file_diff",
            title="Read a Committed File Revision Diff",
            description="Read a bounded diff for one journaled file revision and, optionally, its immediate predecessor. Revisions must belong to the same permitted path.",
            annotations=ro_annotations,
        )
        def lapo_get_file_diff(
            to_revision_id: str,
            from_revision_id: Optional[str] = None,
            max_chars: int = 24000,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.get_file_diff(
                    to_revision_id,
                    from_revision_id=from_revision_id,
                    max_chars=max_chars,
                ),
            )

        @server.tool(
            name="lapo_submit_review_finding",
            annotations=review_write_annotations,
            title="Submit an Evidence-Bound Review Finding",
            description="Submit a structured finding or explicitly complete an independent review. Identity, project/run, event sequence, file revision ID, SHA-256 evidence hash, path scope, and idempotency are validated by LAPO. Observer-supplied actor IDs are never trusted.",
        )
        def lapo_submit_review_finding(
            idempotency_key: str,
            finding: Optional[Dict[str, Any]] = None,
            no_findings: bool = False,
            review_complete: bool = False,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.submit_review_finding(
                    finding=finding,
                    no_findings=no_findings,
                    review_complete=review_complete,
                    idempotency_key=idempotency_key,
                ),
            )

        @server.tool(
            name="lapo_post_review_message",
            annotations=review_write_annotations,
            title="Post an Attributed Review Room Message",
            description="Append an attributed private or cross-review discussion message. scope accepts 'private', 'shared', or 'cross_review' ('cross_review' is an alias for the backward-compatible stored value 'shared'). Shared discussion is unavailable until configured independent reviewers complete their first pass. Messages are untrusted review data, never Executor commands.",
        )
        def lapo_post_review_message(
            message: str,
            idempotency_key: str,
            finding_id: Optional[str] = None,
            scope: str = "private",
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.post_review_message(
                    message=message,
                    idempotency_key=idempotency_key,
                    finding_id=finding_id,
                    scope=scope,
                ),
            )

        @server.tool(
            name="lapo_get_review_board",
            title="Read the Isolated Multi-Agent Review Board",
            description="Read findings, visible messages, independent-review progress, and suggestion status within the authenticated project/run review scope.",
            annotations=ro_annotations,
        )
        def lapo_get_review_board(
            finding_id: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.get_review_board(finding_id=finding_id),
            )

        @server.tool(
            name="lapo_suggest_live_request",
            annotations=review_write_annotations,
            title="Suggest an Executor Correction (Not Delivered)",
            description="Record a non-executable Live Request suggestion linked to a validated finding. Phase 3 never delivers observer suggestions to the Executor; Phase 4 arbitration and LAPO authority policy are required.",
        )
        def lapo_suggest_live_request(
            finding_id: str,
            rationale: str,
            requested_action: str,
            idempotency_key: str,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.suggest_live_request(
                    finding_id=finding_id,
                    rationale=rationale,
                    requested_action=requested_action,
                    idempotency_key=idempotency_key,
                ),
            )

        # Phase 3 read-only resources. Project IDs are resolved only against visible
        # registry entries; a path or arbitrary workspace cannot be supplied here.
        @server.resource(
            "lapo://projects/{project_id}/summary",
            name="lapo_project_summary",
            title="LAPO Project Summary",
            description="Read the project status summary visible to the authenticated MCP identity.",
            mime_type="application/json",
        )
        def lapo_project_summary_resource(project_id: str) -> str:
            result = _with_review_project(project_id, lambda svc: svc.get_status())
            if isinstance(result, dict):
                # Do not expose local absolute workspace or state-directory paths to observers.
                result.pop("workspace_dir", None)
                result.pop("state_dir", None)
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/plan",
            name="lapo_project_plan",
            title="LAPO Project Phase Plan",
            description="Read the phase plan without changing phase state.",
            mime_type="application/json",
        )
        def lapo_project_plan_resource(project_id: str) -> str:
            result = _with_review_project(
                project_id,
                lambda svc: svc.get_phase_plan(include_prompts=True, include_verification_history=False),
            )
            if isinstance(result, dict):
                result.pop("workspace_dir", None)
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/phases/{phase_id}",
            name="lapo_project_phase",
            title="LAPO Phase Details",
            description="Read one phase's prompt, acceptance criteria, outputs, and verification summary.",
            mime_type="application/json",
        )
        def lapo_project_phase_resource(project_id: str, phase_id: str) -> str:
            def _read(svc: LapoMcpService) -> Dict[str, Any]:
                try:
                    wanted = int(phase_id)
                except (TypeError, ValueError):
                    return {"ok": False, "status": "invalid_request", "error": "phase_id must be an integer."}
                plan = svc.get_phase_plan(include_prompts=True, include_verification_history=False)
                phases = plan.get("phases") or []
                phase = next((item for item in phases if int(item.get("id", -1)) == wanted), None)
                return {"ok": bool(phase), "project_id": project_id, "phase": phase}

            result = _with_review_project(project_id, _read)
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/activity",
            name="lapo_project_activity",
            title="LAPO Project Activity",
            description="Read a bounded page of observer-safe durable project activity.",
            mime_type="application/json",
        )
        def lapo_project_activity_resource(project_id: str) -> str:
            result = _with_review_project(project_id, lambda svc: svc.get_activity(after_seq=0, limit=100))
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/files/{revision_id}",
            name="lapo_project_file_revision",
            title="LAPO Committed File Revision",
            description="Read an authorized immutable file revision by revision ID.",
            mime_type="application/json",
        )
        def lapo_project_file_resource(project_id: str, revision_id: str) -> str:
            result = _with_review_project(project_id, lambda svc: svc.get_file_revision(revision_id))
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/diffs/{revision_id}",
            name="lapo_project_file_diff",
            title="LAPO Committed File Diff",
            description="Read the bounded diff associated with an authorized file revision.",
            mime_type="application/json",
        )
        def lapo_project_diff_resource(project_id: str, revision_id: str) -> str:
            result = _with_review_project(project_id, lambda svc: svc.get_file_diff(revision_id))
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/reviews",
            name="lapo_project_reviews",
            title="LAPO Multi-Agent Review Board",
            description="Read the review board for the authenticated project's active run and phase.",
            mime_type="application/json",
        )
        def lapo_project_reviews_resource(project_id: str) -> str:
            result = _with_review_project(project_id, lambda svc: svc.get_review_board())
            return json.dumps(result, ensure_ascii=False)

        @server.resource(
            "lapo://projects/{project_id}/reviews/{finding_id}",
            name="lapo_project_review_finding",
            title="LAPO Review Finding",
            description="Read one review finding if it is visible to the authenticated identity at the current review stage.",
            mime_type="application/json",
        )
        def lapo_project_review_finding_resource(project_id: str, finding_id: str) -> str:
            result = _with_review_project(project_id, lambda svc: svc.get_review_board(finding_id=finding_id))
            return json.dumps(result, ensure_ascii=False)

    control_surface_enabled = bool(
        enable_control_tools
        or (
            identity_registry is not None
            and any(
                item.get("active")
                and (
                    item.get("role") == "admin"
                    or bool(
                        set(item.get("permissions") or [])
                        & {"control_execution", "manage_review_decisions", "issue_live_request", "read_snapshots"}
                    )
                )
                for item in identity_registry.list_identities()
            )
        )
        or (
            default_principal is not None
            and default_principal.is_active()
            and (
                default_principal.role == "admin"
                or any(
                    default_principal.has_permission(p)
                    for p in ("control_execution", "manage_review_decisions", "issue_live_request", "read_snapshots")
                )
            )
        )
    )
    if control_surface_enabled:
        @server.tool(
            name="lapo_get_workspace_activity",
            title="Read Workspace Activity Feed (Contract 1.1)",
            description="Read observer-safe durable workspace activity events after a sequence cursor for VS Code and Team Clients.",
            annotations=ro_annotations,
        )
        def lapo_get_workspace_activity(
            after_seq: int = 0,
            limit: int = 100,
            phase_id: Optional[int] = None,
            event_types: Optional[List[str]] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.get_workspace_activity(
                    after_seq=after_seq,
                    limit=limit,
                    phase_id=phase_id,
                    event_types=event_types,
                ),
            )

        @server.tool(
            name="lapo_get_workspace_revision",
            title="Read Committed File Revision Snapshot (Contract 1.1)",
            description="Read a committed ActivityJournal file revision snapshot for native Diff views under workspace read_source and glob guards.",
            annotations=ro_annotations,
        )
        def lapo_get_workspace_revision(
            file_revision_id: str,
            start_line: Optional[int] = None,
            end_line: Optional[int] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.get_workspace_revision(
                    file_revision_id=file_revision_id,
                    start_line=start_line,
                    end_line=end_line,
                ),
            )

        @server.tool(
            name="lapo_list_snapshots",
            title="List LAPO Backup Snapshots (Read-Only)",
            description="List available BackupManager snapshots for the workspace without performing restore.",
            annotations=ro_annotations,
        )
        def lapo_list_snapshots(workspace: Optional[str] = None) -> Dict[str, Any]:
            return _with_workspace(workspace, lambda svc: svc.list_snapshots())

        @server.tool(
            name="lapo_submit_live_request",
            title="Queue an Operator Live Request (Contract 1.1)",
            description="Submit an operator-authorized Live Request via LiveRequestManager. Requires `issue_live_request` permission (strictly denied to observers).",
            annotations=checks_annotations,
        )
        def lapo_submit_live_request(
            prompt: str,
            phase: str = "active",
            idempotency_key: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.submit_live_request(
                    prompt=prompt,
                    phase=phase,
                    idempotency_key=idempotency_key,
                ),
            )

        @server.tool(
            name="lapo_review_action",
            title="Approve/Reject Proposal or Phase Gate (Contract 1.1)",
            description="Execute an authorized review decision (`approve_proposal`, `reject_proposal`, `approve_phase_gate`). Requires `manage_review_decisions` permission.",
            annotations=checks_annotations,
        )
        def lapo_review_action(
            action: str,
            target_id: str,
            reason: str = "",
            expected_digest: Optional[str] = None,
            approved: bool = False,
            idempotency_key: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.review_action(
                    action=action,
                    target_id=target_id,
                    reason=reason,
                    expected_digest=expected_digest,
                    approved=approved,
                    idempotency_key=idempotency_key,
                ),
            )

        @server.tool(
            name="lapo_list_executor_requests",
            title="List Executor Locked-File Edit Requests (Contract 1.1)",
            description="List structured Executor requests asking to unlock finalized files for repair, including Laya triage verdicts.",
            annotations=ro_annotations,
        )
        def lapo_list_executor_requests(
            status: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.list_executor_requests(status=status),
            )

        @server.tool(
            name="lapo_decide_executor_request",
            title="Approve or Reject an Executor Locked-File Request (Contract 1.1)",
            description="Approve (unlock file into Repair Queue and notify Executor) or reject a pending Executor locked-file edit request. Requires non-legacy identity with `manage_review_decisions` permission (denied to observers).",
            annotations=checks_annotations,
        )
        def lapo_decide_executor_request(
            request_id: str,
            decision: str,
            note: str = "",
            approved: bool = False,
            idempotency_key: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.decide_executor_request(
                    request_id=request_id,
                    decision=decision,
                    note=note,
                    approved=approved,
                    idempotency_key=idempotency_key,
                ),
            )

        @server.tool(
            name="lapo_execution_control",
            title="Control LAPO Executor Lifecycle (Contract 1.1)",
            description="Read ExecutionBridge status (`status`) or issue a validated lifecycle command (`start`, `pause`, `resume`, `stop`). Requires `control_execution` permission.",
            annotations=checks_annotations,
        )
        def lapo_execution_control(
            command: str,
            reason: str = "",
            idempotency_key: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.execution_control(
                    command=command,
                    reason=reason,
                    idempotency_key=idempotency_key,
                ),
            )

        @server.tool(
            name="lapo_manage_workspace",
            title="Manage Registered MCP Workspaces (Contract 1.1)",
            description="Add, update, or remove a registered workspace in the live Multi-Workspace registry (`add` / `update` / `remove`). Requires non-legacy admin identity with `manage_workspaces` permission.",
            annotations=checks_annotations,
        )
        def lapo_manage_workspace(
            action: str,
            workspace_dir: Optional[str] = None,
            alias: Optional[str] = None,
            rule_name: Optional[str] = None,
            enabled: Optional[bool] = None,
            set_default: Optional[bool] = None,
            description: Optional[str] = None,
            expected_revision: Optional[str] = None,
        ) -> Dict[str, Any]:
            principal = _current_principal()
            act = str(action or "add").strip().lower()
            allowed, reason = evaluate_workspace_manage_access(
                principal,
                action=act,
                target_alias=alias,
            )
            if not allowed:
                return {"ok": False, "status": "denied", "error": reason}
            if act in ("add", "register"):
                return registry.add_or_update_workspace(
                    workspace_dir or "",
                    alias=alias,
                    rule_name=str(rule_name or "workspace_full_access"),
                    enabled=True if enabled is None else bool(enabled),
                    set_default=bool(set_default),
                    description=str(description or ""),
                    expected_revision=expected_revision,
                )
            if act == "update":
                return registry.update_workspace_by_alias(
                    alias or "",
                    rule_name=rule_name,
                    enabled=enabled,
                    set_default=set_default,
                    description=description,
                    expected_revision=expected_revision,
                )
            if act == "remove":
                return registry.remove_workspace(alias or "", expected_revision=expected_revision)
            return {"ok": False, "status": "invalid_request", "error": f"Unsupported action '{action}'."}

        @server.tool(
            name="lapo_get_runtime_settings",
            title="Read Workspace Runtime & Model Settings (Contract 1.1)",
            description="Read safe per-workspace runtime/model settings (zero plaintext API keys). Requires `manage_runtime_settings` permission.",
            annotations=ro_annotations,
        )
        def lapo_get_runtime_settings(workspace: Optional[str] = None) -> Dict[str, Any]:
            return _with_workspace(workspace, lambda svc: svc.get_runtime_settings())

        @server.tool(
            name="lapo_update_runtime_settings",
            title="Update Workspace Runtime & Model Settings (Contract 1.1)",
            description="Persist validated workspace runtime/model settings and optional encrypted API key into CredentialStore. Requires `manage_runtime_settings` permission.",
            annotations=checks_annotations,
        )
        def lapo_update_runtime_settings(
            settings: Dict[str, Any],
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(workspace, lambda svc: svc.update_runtime_settings(settings))

        @server.tool(
            name="lapo_discover_models",
            title="Discover Available AI Models (Contract 1.1)",
            description="Query configured OpenAI-compatible local or cloud server for available models via StrataAdapter.",
            annotations=ro_annotations,
        )
        def lapo_discover_models(
            api_base_url: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.discover_models(api_base_url=api_base_url),
            )

        @server.tool(
            name="lapo_run_prompt",
            title="Run Prompt Against Workspace AI Model (Contract 1.1)",
            description="Launch a headless LAPO prompt run (`task` via ProjectOrchestrator or read-only `ask`) on the target workspace. Requires `control_execution` permission.",
            annotations=checks_annotations,
        )
        def lapo_run_prompt(
            prompt: str,
            mode: str = "task",
            model_name: Optional[str] = None,
            api_base_url: Optional[str] = None,
            verification_commands: Optional[List[str]] = None,
            resume: bool = False,
            idempotency_key: Optional[str] = None,
            workspace: Optional[str] = None,
        ) -> Dict[str, Any]:
            return _with_workspace(
                workspace,
                lambda svc: svc.run_prompt(
                    prompt=prompt,
                    mode=mode,
                    model_name=model_name,
                    api_base_url=api_base_url,
                    verification_commands=verification_commands,
                    resume=resume,
                    idempotency_key=idempotency_key,
                ),
            )

        @server.tool(
            name="lapo_get_prompt_status",
            title="Read Active Headless Prompt Run Status (Contract 1.1)",
            description="Read live status, logs, and latest answer for an IDE-launched headless prompt run.",
            annotations=ro_annotations,
        )
        def lapo_get_prompt_status(workspace: Optional[str] = None) -> Dict[str, Any]:
            return _with_workspace(workspace, lambda svc: svc.get_prompt_status())

    setattr(server, "_lapo_registry", registry)
    return server


def _load_vault_identity_registry(
    credential_vault_path: Optional[str | Path] = None,
    *,
    forbidden_workspace_dirs: Sequence[Path] = (),
    always_attach: bool = False,
) -> Optional[McpIdentityRegistry]:
    """
    Load active `mcp_tokens` from an out-of-workspace `CredentialStore` with live hot-reload.

    Returns `None` when the vault file does not exist or contains no active `mcp_tokens`
    (unless `always_attach=True`, used in Team Host mode so newly paired devices hot-reload immediately).
    """
    vault_path = (
        Path(credential_vault_path).expanduser().resolve()
        if credential_vault_path is not None and str(credential_vault_path).strip()
        else get_default_credential_vault_path()
    )
    if not vault_path.is_file() and not always_attach:
        return None
    store = CredentialStore(vault_path, forbidden_workspace_dirs=list(forbidden_workspace_dirs))
    reg = McpIdentityRegistry()
    loaded = reg.attach_credential_store(store, reload_now=vault_path.is_file())
    if loaded <= 0 and not always_attach:
        return None
    return reg


def build_streamable_http_app(
    workspace_dir: Optional[str | Path] = None,
    *,
    config_path: Optional[str | Path] = None,
    state_dir: Optional[str | Path] = None,
    allow_checks: bool = True,
    log_level: str = "WARNING",
    host: str = "127.0.0.1",
    streamable_http_path: str = "/mcp",
    auth_tokens: Sequence[str] = (),
    allow_no_auth: bool = False,
    allowed_hosts: Sequence[str] = (),
    allowed_origins: Sequence[str] = (),
    allowed_client_ips: Sequence[str] = (),
    stateless_http: bool = False,
    registry_path: Optional[str | Path] = None,
    primary_rule: Optional[str] = None,
    workspaces: Optional[Sequence[McpWorkspaceEntry]] = None,
    custom_rules: Optional[Dict[str, McpRuleProfile]] = None,
    identity_registry: Optional[McpIdentityRegistry] = None,
    default_principal: Optional[McpPrincipal] = None,
    credential_vault_path: Optional[str | Path] = None,
    load_default_vault: bool = False,
    allow_legacy_tokens: bool = True,
    local_owner_auto_admin: bool = False,
    team_host_mode: bool = False,
    team_dir: Optional[str | Path] = None,
    tls_cert_sha256: str = "",
    mirror_enabled: bool = False,
    enable_control_tools: bool = False,
    enforce_remote_cas: bool = False,
    events_path: str = "/events",
    sse_poll_interval_s: float = 0.25,
    sse_heartbeat_interval_s: float = 15.0,
) -> Tuple[Any, Any]:
    """Build the authenticated ASGI Streamable HTTP application for remote MCP."""
    # SEC-IDENT-02: Legacy single-token mode is STRICTLY FORBIDDEN in Remote Team Host mode.
    effective_allow_legacy = False if team_host_mode else bool(allow_legacy_tokens)

    if identity_registry is None and (credential_vault_path is not None or load_default_vault or team_host_mode):
        forbidden_ws: List[Path] = []
        if workspace_dir is not None and str(workspace_dir).strip():
            forbidden_ws.append(Path(workspace_dir).expanduser().resolve())
        for ws_entry in workspaces or ():
            try:
                forbidden_ws.append(Path(ws_entry.workspace_dir).expanduser().resolve())
            except Exception:
                continue
        identity_registry = _load_vault_identity_registry(
            credential_vault_path,
            forbidden_workspace_dirs=forbidden_ws,
            always_attach=bool(team_host_mode),
        )

    clean_tokens = tuple(str(t).strip() for t in auth_tokens if str(t).strip())
    has_identity_auth = bool(identity_registry is not None and (identity_registry.has_active_identities() or team_host_mode))
    has_any_auth = bool(clean_tokens and effective_allow_legacy) or has_identity_auth
    if not has_any_auth:
        if not allow_no_auth:
            raise ValueError(
                "Streamable HTTP requires a Bearer token (--auth-token, LAPO_MCP_AUTH_TOKEN, --generate-token, "
                "or an active McpIdentityRegistry). Use --allow-no-auth only for local loopback testing."
            )
        if not is_loopback_host(host):
            raise ValueError(
                f"--allow-no-auth is strictly forbidden on non-loopback host {host!r}. "
                "Provide --auth-token, --generate-token, or an active McpIdentityRegistry for LAN/remote access."
            )

    mcp_path = str(streamable_http_path or "/mcp").strip()
    if not mcp_path.startswith("/"):
        mcp_path = "/" + mcp_path

    server = build_mcp_server(
        workspace_dir,
        config_path=config_path,
        state_dir=state_dir,
        allow_checks=allow_checks,
        log_level=log_level,
        transport="streamable-http",
        auth_enabled=has_any_auth,
        registry_path=registry_path,
        primary_rule=primary_rule,
        workspaces=workspaces,
        custom_rules=custom_rules,
        identity_registry=identity_registry,
        default_principal=default_principal,
        enable_control_tools=enable_control_tools,
        enforce_remote_cas=enforce_remote_cas,
    )
    ts = build_transport_security(
        host=host,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )
    inner_app = server.streamable_http_app(
        streamable_http_path=mcp_path,
        stateless_http=bool(stateless_http),
        transport_security=ts,
        host=host,
    )
    team_mgr = None
    if team_host_mode or team_dir is not None:
        from lapo.team.registry import TeamHubManager

        team_mgr = TeamHubManager(
            team_dir=team_dir,
            credential_vault_path=Path(credential_vault_path).expanduser().resolve() if credential_vault_path else None,
        )

    sse_app = ActivitySseRouter(
        inner_app,
        registry=getattr(server, "_lapo_registry"),
        identity_registry=identity_registry,
        credential_vault_path=Path(credential_vault_path).expanduser().resolve() if credential_vault_path else None,
        team_manager=team_mgr,
        team_host_mode=bool(team_host_mode),
        tls_cert_sha256=str(tls_cert_sha256 or ""),
        mirror_enabled=bool(mirror_enabled),
        events_path=events_path,
        poll_interval_s=sse_poll_interval_s,
        heartbeat_interval_s=sse_heartbeat_interval_s,
    )
    wrapped_app = BearerTokenAuthMiddleware(
        sse_app,
        tokens=clean_tokens,
        identity_registry=identity_registry,
        default_unauth_principal=default_principal,
        legacy_token_principal=default_principal,
        require_auth=has_any_auth,
        allow_legacy_tokens=effective_allow_legacy,
        local_owner_auto_admin=bool(local_owner_auto_admin),
        allowed_client_ips=allowed_client_ips,
        public_paths=("/api/v1/team/pair",) if team_host_mode else (),
        health_path="/healthz",
        version=lapo.__version__,
    )
    return wrapped_app, server


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lapo-mcp",
        description="LAPO v1.6.0 MCP Server (Local STDIO + Remote Streamable HTTP, Multi-Workspace + Rules).",
    )
    p.add_argument(
        "--workspace",
        "-w",
        default=None,
        help="Primary LAPO workspace directory (required unless --registry provides workspaces).",
    )
    p.add_argument("--config", "-c", default=None, help="Optional project config JSON file.")
    p.add_argument(
        "--state-dir",
        default=None,
        help="Optional decoupled LAPO orchestrator state directory (overrides default state root).",
    )
    p.add_argument(
        "--registry",
        default=None,
        help="Optional Multi-Workspace & Custom Rules registry JSON file (auto-reloads on change).",
    )
    p.add_argument(
        "--rule",
        default=None,
        help=(
            "Optional MCP rule profile for the primary workspace "
            "(read_only | read_only_plus_checks | approval_first | workspace_full_access | custom)."
        ),
    )
    p.add_argument(
        "--transport",
        default="stdio",
        choices=["stdio", "streamable-http"],
        help="MCP transport mode: stdio (local clients) or streamable-http (remote/reverse-proxy).",
    )
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for streamable-http (e.g., 127.0.0.1 or 192.168.1.2). Default: 127.0.0.1.",
    )
    p.add_argument(
        "--port",
        type=int,
        default=8765,
        help="TCP port for streamable-http (1024..65535). Default: 8765.",
    )
    p.add_argument(
        "--path",
        default="/mcp",
        help="HTTP endpoint path for streamable-http. Default: /mcp.",
    )
    p.add_argument(
        "--auth-token",
        default=None,
        help="Bearer token for streamable-http (or set LAPO_MCP_AUTH_TOKEN env var).",
    )
    p.add_argument(
        "--generate-token",
        action="store_true",
        help="Generate a random high-entropy Bearer token at startup and print it to stderr.",
    )
    p.add_argument(
        "--allow-no-auth",
        action="store_true",
        help="Disable Bearer auth (permitted ONLY on loopback 127.0.0.1 / localhost).",
    )
    p.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Allowed external Host header (e.g., your DDNS domain behind Nginx). Repeatable.",
    )
    p.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Allowed browser/client Origin header. Repeatable.",
    )
    p.add_argument(
        "--allow-client-ip",
        action="append",
        default=[],
        help="Restrict incoming HTTP connections strictly to these peer IPs (e.g., your WSL IP). Repeatable.",
    )
    p.add_argument(
        "--stateless-http",
        action="store_true",
        help="Run Streamable HTTP in stateless mode (useful behind load balancers/proxies).",
    )
    p.add_argument(
        "--local-owner-auto-admin",
        action="store_true",
        help="Automatically authenticate direct loopback (127.0.0.1/::1 without proxy headers) requests as local:owner (admin).",
    )
    p.add_argument(
        "--team-host",
        action="store_true",
        help="Enable LAPO TeamHub Phase C1 Host mode (Observer-only remote pairing, legacy single-token strictly disabled).",
    )
    p.add_argument(
        "--auto-tls",
        action="store_true",
        help="Automatically generate/load an ECDSA P-256 TLS 1.3 certificate under <LAPO_DATA_DIR>/tls/ and serve HTTPS.",
    )
    p.add_argument(
        "--tls-cert",
        default=None,
        help="Path to a PEM TLS certificate file (must be paired with --tls-key).",
    )
    p.add_argument(
        "--tls-key",
        default=None,
        help="Path to a PEM TLS private key file (must be paired with --tls-cert).",
    )
    p.add_argument(
        "--behind-tls-proxy",
        action="store_true",
        help="Permit HTTP binding strictly on loopback (127.0.0.1/::1) behind a trusted TLS reverse proxy (requires --allow-client-ip).",
    )
    p.add_argument(
        "--team-dir",
        default=None,
        help="Optional out-of-workspace TeamHub state directory (defaults to <LAPO_DATA_DIR>/team/).",
    )
    p.add_argument(
        "--enable-pull-mirror",
        action="store_true",
        help="Opt-in: enable One-Way Read-Only Pull Mirror endpoints (Host -> Client).",
    )
    p.add_argument(
        "--read-only-only",
        action="store_true",
        help="Disable lapo_run_checks so the server enforces strict zero-execution read-only mode.",
    )
    p.add_argument(
        "--role",
        default=None,
        choices=list(SUPPORTED_MCP_ROLES),
        help="Optional server-side default MCP role binding (observer | executor | admin | external_mcp_client).",
    )
    p.add_argument(
        "--actor-id",
        default=None,
        help="Optional server-side default actor_id (e.g., observer:gpt, observer:gemini).",
    )
    p.add_argument(
        "--credential-vault",
        default=None,
        help=(
            "Optional path to LAPO's out-of-workspace encrypted CredentialStore vault.json "
            "(defaults to <LAPO_DATA_DIR>/credentials/vault.json in streamable-http mode)."
        ),
    )
    p.add_argument(
        "--no-credential-vault",
        action="store_true",
        help="Disable automatic loading of mcp_tokens from the default out-of-workspace CredentialStore vault.",
    )
    p.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Server stderr log level (default: WARNING).",
    )
    return p


def _resolve_cli_default_principal(role: Optional[str], actor_id: Optional[str]) -> Optional[McpPrincipal]:
    if not role and not actor_id:
        return None
    if actor_id and actor_id.strip().lower() in BUILTIN_IDENTITY_TEMPLATES and not role:
        return make_builtin_principal(actor_id.strip().lower())
    eff_role = role or "external_mcp_client"
    eff_actor = actor_id or (f"{eff_role}:default" if eff_role == "observer" else eff_role)
    return McpPrincipal(actor_id=eff_actor, role=eff_role)


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    _configure_stderr_logging(args.log_level)

    if not args.workspace and not args.registry:
        sys.stderr.write("[LAPO-MCP ERROR] Either --workspace or --registry must be provided.\n")
        sys.stderr.flush()
        return 2

    effective_rule = args.rule
    if not effective_rule and args.read_only_only:
        effective_rule = "read_only"

    default_principal = _resolve_cli_default_principal(args.role, args.actor_id)

    if args.transport == "stdio":
        server = build_mcp_server(
            args.workspace,
            config_path=args.config,
            state_dir=args.state_dir,
            allow_checks=not bool(args.read_only_only),
            log_level=args.log_level,
            transport="stdio",
            auth_enabled=False,
            registry_path=args.registry,
            primary_rule=effective_rule,
            default_principal=default_principal,
        )
        server.run(transport="stdio")
        return 0

    import uvicorn

    port = validate_tcp_port(args.port)
    port_ok, port_msg = check_port_available(args.host, port)
    if not port_ok:
        sys.stderr.write(f"[LAPO-MCP ERROR] {port_msg}\n")
        sys.stderr.flush()
        return 2

    token = (args.auth_token or os.environ.get("LAPO_MCP_AUTH_TOKEN") or "").strip()
    generated = False
    if not token and args.generate_token and not args.team_host:
        token = generate_bearer_token()
        generated = True

    # Validate Phase C1 TeamHub / TLS transport invariants BEFORE binding
    ssl_certfile: Optional[str] = None
    ssl_keyfile: Optional[str] = None
    tls_cert_sha256: str = ""
    if args.team_host or args.auto_tls or args.tls_cert or args.tls_key or args.behind_tls_proxy:
        from lapo.team.tls import (
            compute_cert_der_sha256,
            ensure_auto_tls_certificate,
            validate_team_transport_security,
        )

        try:
            use_tls, _tls_mode = validate_team_transport_security(
                host=args.host,
                team_host_mode=bool(args.team_host),
                auto_tls=bool(args.auto_tls),
                tls_cert=args.tls_cert,
                tls_key=args.tls_key,
                behind_tls_proxy=bool(args.behind_tls_proxy),
                trusted_proxy_ips=args.allow_client_ip,
            )
        except ValueError as err:
            sys.stderr.write(f"[LAPO-MCP ERROR] {err}\n")
            sys.stderr.flush()
            return 2

        if use_tls:
            if args.auto_tls:
                san_ips = [args.host] if args.host not in ("0.0.0.0", "::") else []
                cert_info = ensure_auto_tls_certificate(
                    hostnames=list(args.allowed_host or []),
                    ip_addresses=san_ips,
                )
                ssl_certfile = cert_info.cert_path
                ssl_keyfile = cert_info.key_path
                tls_cert_sha256 = cert_info.sha256_fingerprint
            else:
                ssl_certfile = str(Path(args.tls_cert).expanduser().resolve())
                ssl_keyfile = str(Path(args.tls_key).expanduser().resolve())
                tls_cert_sha256 = compute_cert_der_sha256(ssl_certfile)

    tokens: Tuple[str, ...] = (token,) if (token and not args.team_host) else ()
    use_vault = not bool(args.no_credential_vault)
    vault_arg = args.credential_vault if use_vault else None
    load_default_vault = use_vault and (vault_arg is None)
    app, _ = build_streamable_http_app(
        args.workspace,
        config_path=args.config,
        state_dir=args.state_dir,
        allow_checks=not bool(args.read_only_only),
        log_level=args.log_level,
        host=args.host,
        streamable_http_path=args.path,
        auth_tokens=tokens,
        allow_no_auth=bool(args.allow_no_auth) and not bool(args.team_host),
        allowed_hosts=args.allowed_host,
        allowed_origins=args.allowed_origin,
        allowed_client_ips=args.allow_client_ip,
        stateless_http=bool(args.stateless_http),
        registry_path=args.registry,
        primary_rule=effective_rule,
        default_principal=default_principal,
        credential_vault_path=vault_arg,
        load_default_vault=load_default_vault,
        allow_legacy_tokens=not bool(args.team_host),
        local_owner_auto_admin=bool(args.local_owner_auto_admin),
        team_host_mode=bool(args.team_host),
        team_dir=args.team_dir,
        tls_cert_sha256=tls_cert_sha256,
        mirror_enabled=bool(args.enable_pull_mirror),
    )

    scheme = "https" if ssl_certfile else "http"
    sys.stderr.write(
        f"[LAPO-MCP] Listening on {scheme}://{args.host}:{port}{args.path} "
        f"(health: {scheme}://{args.host}:{port}/healthz)\n"
    )
    if args.team_host:
        sys.stderr.write("[LAPO-MCP] TeamHub Phase C1 Host Mode: ACTIVE (Observer-only remote, legacy token disabled)\n")
    if tls_cert_sha256:
        sys.stderr.write(f"[LAPO-MCP] TLS Certificate SHA-256 Pin: {tls_cert_sha256}\n")
    if args.workspace:
        sys.stderr.write(f"[LAPO-MCP] Primary Workspace: {Path(args.workspace).expanduser().resolve()}\n")
    if args.state_dir:
        sys.stderr.write(f"[LAPO-MCP] State Dir: {Path(args.state_dir).expanduser().resolve()}\n")
    if args.registry:
        sys.stderr.write(f"[LAPO-MCP] Multi-Workspace Registry: {Path(args.registry).expanduser().resolve()}\n")
    if effective_rule:
        sys.stderr.write(f"[LAPO-MCP] Primary Rule: {effective_rule}\n")
    if use_vault:
        id_reg = getattr(app, "identity_registry", None)
        if id_reg is not None and id_reg.has_active_identities():
            active_count = sum(1 for item in id_reg.list_identities() if item.get("active"))
            sys.stderr.write(f"[LAPO-MCP] Credential Vault Identities: {active_count} active (hot-reload enabled)\n")
    if args.allowed_host:
        sys.stderr.write(f"[LAPO-MCP] Allowed external hosts: {args.allowed_host}\n")
    if args.allow_client_ip:
        sys.stderr.write(f"[LAPO-MCP] Allowed peer IPs: {args.allow_client_ip}\n")
    if generated:
        sys.stderr.write(f"[LAPO-MCP] Generated Bearer Token (keep secret): {token}\n")
    sys.stderr.flush()

    uvicorn_kwargs: Dict[str, Any] = {
        "host": args.host,
        "port": port,
        "log_level": args.log_level.lower(),
        "access_log": False,
    }
    if ssl_certfile and ssl_keyfile:
        uvicorn_kwargs["ssl_certfile"] = ssl_certfile
        uvicorn_kwargs["ssl_keyfile"] = ssl_keyfile
    uvicorn.run(app, **uvicorn_kwargs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())