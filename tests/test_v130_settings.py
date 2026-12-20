"""
Unit tests for LAPO v1.3.0 Stage 1:
- Shared GUI/CLI configuration validation (RuntimeConfig, TerminalConfig, BackupConfig)
- Separation of global UserSettings vs per-project `.orchestrator/project_settings.json`
- Legacy `~/.lapo_ui_prefs.json` migration and v1.2.0 backward compatibility
- CLI settings subcommand, precedence rules, and terminal/backup flags
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import lapo.config as config_mod
from lapo.cli import _load_config_from_args, build_parser, main as cli_main
from lapo.config import (
    BackupConfig,
    RuntimeConfig,
    TerminalConfig,
    UserSettings,
    compute_workspace_project_id,
    get_lapo_data_dir,
    load_user_settings,
    save_user_settings,
)
from lapo.models import atomic_write_json


# ---------------------------------------------------------------------------
# 1. TerminalConfig validation
# ---------------------------------------------------------------------------
def test_terminal_config_defaults_and_opt_in_guard() -> None:
    default = TerminalConfig()
    assert default.profile == "restricted"
    assert default.shell == "auto"
    assert default.command_timeout_s == 300
    assert default.redact_secrets is True
    assert default.locked_file_policy == "auto_restore"
    assert default.display_badge() == "Restricted"

    # Trusted Full Access must fail without explicit acknowledgment
    with pytest.raises(ValueError, match="explicit opt-in"):
        TerminalConfig(profile="trusted_full_access")

    trusted = TerminalConfig(
        profile="trusted_full_access",
        trusted_full_access_acknowledged=True,
        shell="powershell",
        command_timeout_s=600,
        locked_file_policy="quarantine",
    )
    assert trusted.profile == "trusted_full_access"
    assert trusted.display_badge() == "Full Access (Trusted)"
    assert TerminalConfig.from_dict(trusted.to_dict()) == trusted


def test_terminal_config_rejects_invalid_values() -> None:
    with pytest.raises(ValueError, match="Invalid terminal profile"):
        TerminalConfig(profile="sudo_root")
    with pytest.raises(ValueError, match="Invalid terminal shell"):
        TerminalConfig(shell="fish")
    with pytest.raises(ValueError, match="at least 5"):
        TerminalConfig(command_timeout_s=2)
    with pytest.raises(ValueError, match="Invalid locked_file_policy"):
        TerminalConfig(locked_file_policy="delete_all")


# ---------------------------------------------------------------------------
# 2. BackupConfig validation, path resolution & mandatory excludes
# ---------------------------------------------------------------------------
def test_backup_config_defaults_intervals_and_excludes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "lapo_data"
    monkeypatch.setenv("LAPO_DATA_DIR", str(data_dir))
    ws = tmp_path / "my_project"
    ws.mkdir()

    bkp = BackupConfig()
    assert bkp.enabled is True
    assert bkp.milestone_on_phase_end is True
    assert bkp.periodic_enabled is True
    assert bkp.periodic_interval_seconds() == 1800
    assert bkp.display_badge() == "Phase + 30m"
    assert ".orchestrator" in bkp.exclude_patterns
    assert "backup" in bkp.exclude_patterns

    # Default storage is outside workspace inside LAPO_DATA_DIR
    resolved_root = bkp.resolve_backup_root(ws)
    assert resolved_root.parent == data_dir.resolve() / "backups"
    assert resolved_root.name == compute_workspace_project_id(ws)
    assert ws.resolve() not in resolved_root.parents

    # Hourly unit calculation
    hourly = BackupConfig(periodic_interval_value=2, periodic_interval_unit="hours")
    assert hourly.periodic_interval_seconds() == 7200
    assert hourly.display_badge() == "Phase + 2h"

    # Even if caller passes empty exclude_patterns, .orchestrator & backup stay excluded
    minimal_excludes = BackupConfig(exclude_patterns=[])
    assert ".orchestrator" in minimal_excludes.exclude_patterns
    assert "backup" in minimal_excludes.exclude_patterns


def test_backup_config_storage_modes_and_validation(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    custom_dir = tmp_path / "external_backups"

    ws_bkp = BackupConfig(storage_mode="workspace")
    assert ws_bkp.resolve_backup_root(ws) == (ws / "backup").resolve()

    custom_bkp = BackupConfig(storage_mode="custom", custom_backup_dir=custom_dir)
    assert custom_bkp.resolve_backup_root(ws) == custom_dir.resolve()
    assert BackupConfig.from_dict(custom_bkp.to_dict()) == custom_bkp

    with pytest.raises(ValueError, match="custom_backup_dir is required"):
        BackupConfig(storage_mode="custom")
    with pytest.raises(ValueError, match="periodic_interval_value"):
        BackupConfig(periodic_interval_value=0)
    with pytest.raises(ValueError, match="periodic_interval_unit"):
        BackupConfig(periodic_interval_unit="days")
    with pytest.raises(ValueError, match="at least 50 MB"):
        BackupConfig(max_total_mb=10)


# ---------------------------------------------------------------------------
# 3. UserSettings separation, secret safety & legacy migration
# ---------------------------------------------------------------------------
def test_user_settings_persistence_and_legacy_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "lapo_data"
    monkeypatch.setenv("LAPO_DATA_DIR", str(data_dir))
    legacy_file = tmp_path / ".lapo_ui_prefs.json"
    monkeypatch.setattr(config_mod, "LEGACY_UI_PREFS_FILE", legacy_file)

    atomic_write_json(
        legacy_file,
        {
            "theme": "light",
            "font_size": 12,
            "last_api_url": "http://127.0.0.1:5678/v1",
            "last_workspace": str(tmp_path / "proj"),
            "last_primary_proxy": "192.168.1.3:38861",
            "api_key": "should-never-persist",
        },
    )

    migrated = load_user_settings()
    assert migrated.theme == "light"
    assert migrated.font_size == 12
    assert migrated.last_api_url == "http://127.0.0.1:5678/v1"
    assert migrated.last_primary_proxy == "http://192.168.1.3:38861"
    assert migrated.default_terminal.profile == "restricted"
    assert migrated.default_backup.storage_mode == "lapo_data"

    # Save to canonical path and verify no secrets leak
    migrated.default_terminal = TerminalConfig(profile="approved_full_access", shell="powershell")
    migrated.default_backup = BackupConfig(periodic_interval_value=45, periodic_interval_unit="minutes")
    saved_path = save_user_settings(migrated)
    assert saved_path == get_lapo_data_dir() / "user_settings.json"

    raw_text = saved_path.read_text(encoding="utf-8")
    assert "should-never-persist" not in raw_text
    assert "api_key" not in raw_text

    reloaded = load_user_settings()
    assert reloaded.default_terminal.profile == "approved_full_access"
    assert reloaded.default_backup.periodic_interval_value == 45


# ---------------------------------------------------------------------------
# 4. RuntimeConfig backward compatibility & per-project settings persistence
# ---------------------------------------------------------------------------
def test_runtime_config_v120_backward_compatibility_and_project_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "legacy_ws"
    ws.mkdir()

    # v1.2.0 config without `terminal` or `backup` keys
    v120_data = {
        "workspace_dir": str(ws),
        "api_base_url": "http://127.0.0.1:47831/v1",
        "model_name": "qwen-coder",
        "context_setting": "128K",
        "auto_restore_locked_on_terminal": False,
        "allowed_commands": ["pytest"],
    }
    cfg = RuntimeConfig.from_dict(v120_data)
    assert cfg.terminal.profile == "restricted"
    assert cfg.terminal.locked_file_policy == "warn_only"
    assert cfg.auto_restore_locked_on_terminal is False
    assert cfg.backup.enabled is True
    assert cfg.backups_dir == (cfg.orchestrator_dir / "backups").resolve()

    # Save per-project settings separately from global UserSettings
    cfg.terminal = TerminalConfig(profile="approved_full_access", shell="cmd", command_timeout_s=180)
    cfg.backup = BackupConfig(periodic_interval_value=1, periodic_interval_unit="hours")
    saved_file = cfg.save_project_settings()
    assert saved_file == cfg.project_settings_file.resolve()

    loaded_dict = RuntimeConfig.load_project_settings(ws)
    assert isinstance(loaded_dict, dict)
    assert "api_key" not in loaded_dict
    rebuilt = RuntimeConfig.from_dict(loaded_dict)
    assert rebuilt.terminal.profile == "approved_full_access"
    assert rebuilt.terminal.shell == "cmd"
    assert rebuilt.backup.periodic_interval_seconds() == 3600


# ---------------------------------------------------------------------------
# 5. CLI shared validation, precedence & `lapo settings` command
# ---------------------------------------------------------------------------
def test_cli_loads_project_settings_and_applies_flag_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "cli_ws"
    ws.mkdir()

    base_cfg = RuntimeConfig(
        workspace_dir=ws,
        terminal=TerminalConfig(profile="approved_full_access", shell="powershell", command_timeout_s=240),
        backup=BackupConfig(periodic_interval_value=15, periodic_interval_unit="minutes"),
    )
    base_cfg.save_project_settings()

    parser = build_parser()

    # Inherits saved project settings when flags omitted
    args_inherit = parser.parse_args(["run", "--workspace", str(ws)])
    cfg_inherit, _ = _load_config_from_args(args_inherit)
    assert cfg_inherit.terminal.profile == "approved_full_access"
    assert cfg_inherit.terminal.shell == "powershell"
    assert cfg_inherit.backup.periodic_interval_value == 15

    # Explicit CLI flags override saved project settings
    custom_bkp = tmp_path / "custom_bkp"
    args_override = parser.parse_args(
        [
            "run",
            "--workspace",
            str(ws),
            "--terminal-profile",
            "restricted",
            "--terminal-timeout",
            "90",
            "--backup-dir",
            str(custom_bkp),
            "--backup-interval",
            "2",
            "--backup-unit",
            "hours",
        ]
    )
    cfg_override, _ = _load_config_from_args(args_override)
    assert cfg_override.terminal.profile == "restricted"
    assert cfg_override.terminal.command_timeout_s == 90
    assert cfg_override.backup.storage_mode == "custom"
    assert cfg_override.backup.custom_backup_dir == custom_bkp.resolve()
    assert cfg_override.backup.periodic_interval_seconds() == 7200

    # Shared validation blocks trusted_full_access without explicit flag in CLI too
    args_unacked = parser.parse_args(
        ["run", "--workspace", str(ws), "--terminal-profile", "trusted_full_access"]
    )
    with pytest.raises(ValueError, match="explicit opt-in"):
        _load_config_from_args(args_unacked)

    args_acked = parser.parse_args(
        [
            "run",
            "--workspace",
            str(ws),
            "--terminal-profile",
            "trusted_full_access",
            "--acknowledge-trusted-full-access",
        ]
    )
    cfg_acked, _ = _load_config_from_args(args_acked)
    assert cfg_acked.terminal.profile == "trusted_full_access"
    assert cfg_acked.terminal.trusted_full_access_acknowledged is True


def test_cli_settings_and_init_config_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "proj_ws"
    ws.mkdir()

    # `lapo init-config` emits structured terminal & backup blocks
    init_dir = tmp_path / "starter"
    assert cli_main(["init-config", "--directory", str(init_dir)]) == 0
    project_json = json.loads((init_dir / "project.json").read_text(encoding="utf-8"))
    assert project_json["terminal"]["profile"] == "restricted"
    assert project_json["backup"]["storage_mode"] == "lapo_data"

    # `lapo settings --workspace ... --json` returns valid combined payload
    capsys.readouterr()
    assert cli_main(["settings", "--workspace", str(ws), "--json"]) == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["project_settings_loaded"] is False
    assert payload["effective_project_config"]["terminal"]["profile"] == "restricted"
    assert payload["effective_project_config"]["backup"]["enabled"] is True


def test_ui_settings_dialog_and_main_window_importable() -> None:
    from lapo.ui.main_window import LapoMainWindow
    from lapo.ui.settings_dialog import SettingsDialog

    assert LapoMainWindow is not None
    assert SettingsDialog is not None