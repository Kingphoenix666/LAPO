"""
Unit & integration tests for LAPO v1.6.0 enhancements:
- Decoupled StateStorageConfig (`lapo_data`, `custom`, `workspace`) & legacy `.orchestrator` detection
- Sensitive file & virtualenv filtering in WorkspaceTools and LapoMcpService
- External terminal log reading & clean workspace session archiving
- Cross-platform firewall planning, port availability checks & Nginx snippet generation
- McpServerManager command/env hygiene (token strictly in env, never in argv or disk)
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest

from lapo.config import (
    McpConfig,
    RuntimeConfig,
    StateStorageConfig,
    UserSettings,
    load_user_settings,
    save_user_settings,
)
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.recovery_manager import RecoveryManager
from lapo.core.verification_manager import VerificationManager
from lapo.mcp.firewall_helper import (
    apply_firewall_rule,
    check_port_available,
    firewall_rule_name,
    generate_nginx_snippet,
    plan_firewall_rule,
    validate_tcp_port,
)
from lapo.mcp.manager import McpServerManager, resolve_effective_bind_host
from lapo.mcp.service import LapoMcpService
from lapo.tools.workspace_tools import WorkspaceTools


def test_state_storage_decoupled_default_keeps_workspace_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "lapo_data"
    ws = tmp_path / "clean_proj"
    ws.mkdir()
    monkeypatch.setenv("LAPO_DATA_DIR", str(data_dir))

    cfg = RuntimeConfig(workspace_dir=ws)
    assert cfg.state_storage.storage_mode == "lapo_data"
    assert cfg.orchestrator_dir.is_relative_to(data_dir.resolve())
    cfg.ensure_orchestrator_dirs()

    assert not (ws / ".orchestrator").exists()
    assert cfg.workspace_meta_file.is_file()
    meta = json.loads(cfg.workspace_meta_file.read_text(encoding="utf-8"))
    assert Path(meta["workspace_dir"]) == ws.resolve()
    assert meta["storage_mode"] == "lapo_data"


def test_state_storage_autodetects_legacy_workspace_orchestrator(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "lapo_data"
    ws = tmp_path / "legacy_proj"
    (ws / ".orchestrator").mkdir(parents=True)
    monkeypatch.setenv("LAPO_DATA_DIR", str(data_dir))

    cfg = RuntimeConfig(workspace_dir=ws)
    assert cfg.orchestrator_dir == (ws / ".orchestrator").resolve()


def test_state_storage_rejects_workspace_overlap_and_ancestor(tmp_path: Path) -> None:
    ws = tmp_path / "parent" / "proj"
    ws.mkdir(parents=True)

    with pytest.raises(ValueError, match="identical to workspace_dir"):
        RuntimeConfig(
            workspace_dir=ws,
            state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=ws),
        )

    with pytest.raises(ValueError, match="ancestor directory"):
        RuntimeConfig(
            workspace_dir=ws,
            state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=ws.parent),
        )


def test_recovery_archive_does_not_pollute_workspace_when_external(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "lapo_data"
    ws = tmp_path / "proj_arch"
    ws.mkdir()
    monkeypatch.setenv("LAPO_DATA_DIR", str(data_dir))

    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    rec = RecoveryManager(cfg)
    archived = rec.archive_previous_session()

    assert archived is not None and archived.is_dir()
    assert archived.parent == cfg.orchestrator_dir.parent
    assert list(ws.iterdir()) == []


def test_sensitive_files_and_venv_filtered_in_tools_and_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "sec_proj"
    ws.mkdir()
    (ws / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET_KEY=topsecret\n", encoding="utf-8")
    (ws / ".env.local").write_text("DB_PASS=12345\n", encoding="utf-8")
    (ws / ".env.example").write_text("SECRET_KEY=changeme\n", encoding="utf-8")
    (ws / "server.key").write_text("PRIVATE KEY\n", encoding="utf-8")
    (ws / "cert.pem").write_text("PEM DATA\n", encoding="utf-8")
    (ws / ".venv_mcp").mkdir()
    (ws / ".venv_mcp" / "pyvenv.cfg").write_text("home = x\n", encoding="utf-8")
    (ws / "pkg.egg-info").mkdir()
    (ws / "pkg.egg-info" / "PKG-INFO").write_text("Name: pkg\n", encoding="utf-8")

    cfg = RuntimeConfig(workspace_dir=ws)
    tools = WorkspaceTools(cfg, FileLockManager(cfg), VerificationManager(cfg))

    listing = json.loads(tools.execute("list_dir", {"path": "."}))["entries"]
    assert "app.py" in listing
    assert ".env.example" in listing
    assert ".env" not in listing
    assert ".env.local" not in listing
    assert "server.key" not in listing
    assert "cert.pem" not in listing
    assert ".venv_mcp/" not in listing
    assert "pkg.egg-info/" not in listing

    # Direct read of sensitive files must be blocked
    for blocked in (".env", ".env.local", "server.key", "cert.pem"):
        res = json.loads(tools.execute("read_file", {"path": blocked}))
        assert "error" in res and "Access denied" in res["error"]

    # .env.example remains readable
    ex_out = tools.execute("read_file", {"path": ".env.example"})
    assert "changeme" in ex_out

    # MCP recursive listing also omits sensitive files and .venv*
    svc = LapoMcpService(ws, allow_checks=False)
    rec = svc.list_files(".", recursive=True)
    assert rec["ok"] is True
    assert "app.py" in rec["entries"]
    assert ".env.example" in rec["entries"]
    assert not any(p.endswith((".env", ".env.local", ".key", ".pem")) for p in rec["entries"])
    assert not any(".venv_mcp" in p or ".egg-info" in p for p in rec["entries"])


def test_external_terminal_log_readonly_access(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "log_proj"
    ws.mkdir()
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    (cfg.logs_dir / "terminal_001.log").write_text("line1\nline2\n", encoding="utf-8")

    tools = WorkspaceTools(cfg, FileLockManager(cfg), VerificationManager(cfg))
    out = tools.execute("read_file", {"path": ".orchestrator/logs/terminal_001.log"})
    assert "1 | line1" in out and "2 | line2" in out


def test_mcp_service_loads_project_settings_and_custom_state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "svc_proj"
    ws.mkdir()
    custom_state = tmp_path / "ext_state_for_svc"

    cfg = RuntimeConfig(
        workspace_dir=ws,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=custom_state),
    )
    cfg.ensure_orchestrator_dirs()
    cfg.save_project_settings()

    svc = LapoMcpService(ws, state_dir=custom_state, allow_checks=False)
    st = svc.get_status()
    assert Path(st["state_dir"]) == custom_state.resolve()
    assert st["state_storage_mode"] == "custom"
    assert st["orchestrator_initialized"] is True


def test_firewall_helper_validation_port_probe_and_cross_platform_plans() -> None:
    assert validate_tcp_port(8765) == 8765
    assert firewall_rule_name(9123) == "LAPO-MCP-TCP-9123"

    for bad in (80, 1023, 65536, -1, True, "abc"):
        with pytest.raises(ValueError):
            validate_tcp_port(bad)  # type: ignore[arg-type]

    # Bind an ephemeral port and verify check_port_available detects it as busy
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    busy_port = sock.getsockname()[1]
    try:
        ok, msg = check_port_available("127.0.0.1", busy_port)
        assert ok is False
        assert str(busy_port) in msg
    finally:
        sock.close()

    # Windows plan
    win_allow = plan_firewall_rule(8899, action="allow", platform_name="win32")
    assert win_allow.tool == "netsh"
    assert "profile=private" in win_allow.manual_command
    assert "localport=8899" in win_allow.manual_command

    # Linux UFW plan
    ufw_allow = plan_firewall_rule(
        8899,
        action="allow",
        platform_name="linux",
        which_fn=lambda name: "/usr/sbin/ufw" if name == "ufw" else None,
    )
    assert ufw_allow.tool == "ufw"
    assert "8899/tcp" in ufw_allow.manual_command

    # Linux firewalld plan
    fwd_rem = plan_firewall_rule(
        8899,
        action="remove",
        platform_name="linux",
        which_fn=lambda name: "/usr/bin/firewall-cmd" if name == "firewall-cmd" else None,
    )
    assert fwd_rem.tool == "firewall-cmd"
    assert "--remove-port=8899/tcp" in fwd_rem.manual_command

    # Dry run never executes OS commands
    dry = apply_firewall_rule(8899, action="allow", dry_run=True)
    assert dry.dry_run is True

    # Nginx snippet
    snip = generate_nginx_snippet(upstream_host="192.168.1.2", port=8899, path="/mcp", server_name="dev.example.com")
    assert "proxy_pass http://192.168.1.2:8899/mcp;" in snip
    assert "proxy_buffering off;" in snip


def test_mcp_manager_command_hygiene_and_user_settings_no_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "mgr_proj"
    ws.mkdir()
    ext_state = tmp_path / "mgr_state"
    fake_py = Path(sys.executable)

    mgr = McpServerManager(repo_root=tmp_path, mcp_python=fake_py)
    mcp_cfg = McpConfig(
        enabled=True,
        bind_mode="loopback",
        host="127.0.0.1",
        port=9444,
        path="/mcp",
        allow_checks=False,
        allowed_hosts=["mcp.example.com"],
        allowed_client_ips=["127.0.0.1"],
    )
    assert resolve_effective_bind_host(mcp_cfg) == "127.0.0.1"

    cmd, env, bind_host = mgr.build_command_and_env(
        ws,
        mcp_cfg,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=ext_state),
    )
    assert bind_host == "127.0.0.1"
    assert "--auth-token" not in cmd
    assert mgr.auth_token not in " ".join(cmd)
    assert env["LAPO_MCP_AUTH_TOKEN"] == mgr.auth_token
    assert "--state-dir" in cmd
    assert "--read-only-only" in cmd
    assert "9444" in cmd

    old_tok = mgr.auth_token
    new_tok = mgr.rotate_token(restart_if_running=False)
    assert new_tok != old_tok

    # Verify UserSettings persists mcp & state_storage cleanly with zero tokens
    settings_file = tmp_path / "user_settings.json"
    us = UserSettings(
        default_state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=ext_state),
        default_mcp=mcp_cfg,
    )
    save_user_settings(us, path=settings_file)
    raw_txt = settings_file.read_text(encoding="utf-8")
    assert old_tok not in raw_txt and new_tok not in raw_txt
    reloaded = load_user_settings(path=settings_file)
    assert reloaded.default_mcp.port == 9444
    assert reloaded.default_state_storage.storage_mode == "custom"