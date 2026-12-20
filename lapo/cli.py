"""
Headless-capable Terminal CLI (`lapo`) entrypoint.
Delegates argument parsing to `cli_parser.py`, config/interactive helpers to `cli_config.py`,
and subcommand execution to `cli_commands.py` while preserving 100% import compatibility.
"""

from __future__ import annotations

from typing import List, Optional

from lapo.cli_commands import (
    cmd_audit,
    cmd_backups,
    cmd_delete_backup,
    cmd_init_config,
    cmd_models,
    cmd_profiles,
    cmd_request,
    cmd_restore,
    cmd_run_or_resume,
    cmd_scan_model,
    cmd_settings,
    cmd_status,
    cmd_unlock,
)
from lapo.cli_config import (
    _cli_event_printer,
    _cli_final_review,
    _cli_manual_approval,
    _cli_terminal_approval,
    _interactive_phase_wizard,
    _load_config_from_args,
    _load_workspace_config,
)
from lapo.cli_parser import build_parser
from lapo.cli_review import cmd_review

__all__ = [
    "_cli_event_printer",
    "_cli_final_review",
    "_cli_manual_approval",
    "_cli_terminal_approval",
    "_interactive_phase_wizard",
    "_load_config_from_args",
    "_load_workspace_config",
    "build_parser",
    "cmd_audit",
    "cmd_backups",
    "cmd_delete_backup",
    "cmd_init_config",
    "cmd_models",
    "cmd_profiles",
    "cmd_request",
    "cmd_restore",
    "cmd_review",
    "cmd_run_or_resume",
    "cmd_scan_model",
    "cmd_settings",
    "cmd_status",
    "cmd_unlock",
    "main",
]


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    dispatch = {
        "models": cmd_models,
        "profiles": cmd_profiles,
        "scan-model": cmd_scan_model,
        "settings": cmd_settings,
        "init-config": cmd_init_config,
        "status": cmd_status,
        "audit": cmd_audit,
        "backups": cmd_backups,
        "restore": cmd_restore,
        "delete-backup": cmd_delete_backup,
        "request": cmd_request,
        "unlock": cmd_unlock,
        "review": cmd_review,
    }
    handler = dispatch.get(args.command)
    if handler is not None:
        return handler(args)
    if args.command == "run":
        return cmd_run_or_resume(args, is_resume=False)
    if args.command == "resume":
        return cmd_run_or_resume(args, is_resume=True)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())