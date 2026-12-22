from __future__ import annotations

from pathlib import Path

from lapo.mcp.policies import McpWorkspaceEntry
from lapo.mcp.registry import MultiWorkspaceMcpRegistry


def test_list_workspaces_reports_primary_default_mismatch(tmp_path: Path) -> None:
    primary = tmp_path / "Active_LAPO_Workspace"
    default = tmp_path / "Previous_Default_Project"
    primary.mkdir()
    default.mkdir()

    registry = MultiWorkspaceMcpRegistry(
        primary_workspace=primary,
        workspaces=[
            McpWorkspaceEntry(
                alias="active_workspace",
                workspace_dir=primary,
                rule_name="workspace_full_access",
                is_default=False,
                description="Active LAPO workspace",
            ),
            McpWorkspaceEntry(
                alias="previous_default",
                workspace_dir=default,
                rule_name="workspace_full_access",
                is_default=True,
                description="Previously selected default",
            ),
        ],
    )

    result = registry.list_workspaces()
    assert result["default_workspace"] == "previous_default"
    assert result["primary_workspace"] == "active_workspace"
    assert result["default_workspace_matches_primary"] is False
    assert result["workspace_routing_warning"]["code"] == "MCP_DEFAULT_DIFFERS_FROM_PRIMARY_WORKSPACE"
    assert result["workspace_routing_warning"]["recommended_workspace"] == "active_workspace"
    by_alias = {item["alias"]: item for item in result["workspaces"]}
    assert by_alias["active_workspace"]["is_primary"] is True
    assert by_alias["previous_default"]["is_primary"] is False


def test_list_workspaces_has_no_warning_when_primary_is_default(tmp_path: Path) -> None:
    primary = tmp_path / "Primary"
    primary.mkdir()

    registry = MultiWorkspaceMcpRegistry(
        primary_workspace=primary,
        workspaces=[
            McpWorkspaceEntry(
                alias="primary",
                workspace_dir=primary,
                rule_name="workspace_full_access",
                is_default=True,
            )
        ],
    )

    result = registry.list_workspaces()
    assert result["default_workspace"] == "primary"
    assert result["primary_workspace"] == "primary"
    assert result["default_workspace_matches_primary"] is True
    assert result["workspace_routing_warning"] is None
