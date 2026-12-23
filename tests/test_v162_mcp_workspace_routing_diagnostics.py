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


def test_mcp_service_falls_back_to_workspace_orchestrator_when_external_state_dir_is_empty(tmp_path: Path) -> None:
    import json
    from lapo.mcp.service import LapoMcpService

    ws = tmp_path / "flower_proj"
    ws.mkdir()
    orch = ws / ".orchestrator"
    reports = orch / "reports"
    reports.mkdir(parents=True)
    (orch / "usage.json").write_text(
        json.dumps({"active_model": "huihui-qwen4", "request_count": 7, "prompt_tokens": 1200}),
        encoding="utf-8",
    )
    (reports / "final_report.json").write_text(
        json.dumps({"status": "completed", "phases_completed": 9}),
        encoding="utf-8",
    )

    empty_external = tmp_path / "empty_appdata_state"
    empty_external.mkdir()

    svc = LapoMcpService(ws, state_dir=empty_external)
    usage = svc.get_usage()
    assert usage["exists"] is True
    assert usage["summary"]["active_model"] == "huihui-qwen4"
    assert usage["summary"]["request_count"] == 7

    rep = svc.get_report("final_report.json")
    assert rep["exists"] is True
    assert rep["content"]["phases_completed"] == 9


def test_state_storage_lapo_data_falls_back_when_external_dir_has_no_artifacts(
    tmp_path: Path, monkeypatch
) -> None:
    import json
    from lapo.config import RuntimeConfig, compute_workspace_project_id

    data_dir = tmp_path / "lapo_data"
    monkeypatch.setenv("LAPO_DATA_DIR", str(data_dir))
    ws = tmp_path / "legacy_with_empty_external"
    ws.mkdir()
    orch = ws / ".orchestrator"
    orch.mkdir()
    (orch / "usage.json").write_text(json.dumps({"request_count": 3}), encoding="utf-8")

    # External dir exists (e.g. only workspace_meta.json) but has no runtime artifacts
    ext = data_dir / "state" / compute_workspace_project_id(ws)
    ext.mkdir(parents=True)
    (ext / "workspace_meta.json").write_text("{}", encoding="utf-8")

    cfg = RuntimeConfig(workspace_dir=ws)
    assert cfg.orchestrator_dir == orch.resolve()


def test_sync_registry_updates_stale_state_dir_for_active_workspace(tmp_path: Path) -> None:
    from lapo.config import McpConfig, StateStorageConfig
    from lapo.mcp.manager import McpServerManager
    from lapo.mcp.registry import read_mcp_registry_snapshot

    ws = tmp_path / "proj"
    ws.mkdir()
    old_state = tmp_path / "old_state"
    old_state.mkdir()
    new_state = ws / ".orchestrator"
    new_state.mkdir()
    reg_path = tmp_path / "mcp_registry.json"

    mgr = McpServerManager(registry_path=reg_path)
    mcp_cfg = McpConfig()
    mgr.sync_registry(ws, mcp_cfg, state_dir=old_state, registry_path=reg_path)
    snap1 = read_mcp_registry_snapshot(reg_path)
    assert snap1["workspaces"][0].state_dir == old_state.resolve()

    mgr.sync_registry(
        ws,
        mcp_cfg,
        state_storage=StateStorageConfig(storage_mode="workspace"),
        registry_path=reg_path,
    )
    snap2 = read_mcp_registry_snapshot(reg_path)
    assert snap2["workspaces"][0].state_dir == new_state.resolve()
