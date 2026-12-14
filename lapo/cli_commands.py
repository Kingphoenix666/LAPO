"""
Command handlers for all LAPO CLI subcommands:
`models`, `profiles`, `settings`, `init-config`, `status`, `audit`, `backups`,
`restore`, `delete-backup`, `request`, `unlock`, `run`, and `resume`.
"""

from __future__ import annotations

import argparse
import json
import signal
from pathlib import Path
from typing import Any, Dict, List

from lapo import __version__
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.cli_config import (
    _cli_event_printer,
    CliEventPrinter,
    _cli_final_review,
    _cli_manual_approval,
    _cli_terminal_approval,
    _interactive_phase_wizard,
    _load_config_from_args,
    _load_workspace_config,
)
from lapo.config import (
    DEFAULT_API_BASE_URL,
    LAPO_EXECUTION_PROFILES,
    LAPO_PROFILE_HELP_TEXT,
    STRATA_HOTROD_PROFILES,
    BackupConfig,
    RuntimeConfig,
    TerminalConfig,
    get_user_settings_path,
    load_user_settings,
)
from lapo.core.backup_manager import BackupManager
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.live_request_manager import publish_live_request_file
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.recovery_manager import RecoveryManager
from lapo.core.terminal_runner import TerminalRunner
from lapo.events import EventBus
from lapo.models import atomic_write_json


def cmd_models(args: argparse.Namespace) -> int:
    cfg = RuntimeConfig(
        workspace_dir=Path.cwd(),
        api_base_url=args.url,
        api_key=args.api_key,
    )
    adapter = StrataAdapter(cfg)
    models, err = adapter.discover_models()
    if err:
        print(f"[WARNING] API query issue: {err}")
    if not models:
        print("No models discovered.")
        return 1 if err else 0

    print(f"Discovered {len(models)} model(s) for {cfg.api_base_url}:")
    for m in models:
        print(f"  - {m.display_label}")
    return 0


def cmd_profiles(args: argparse.Namespace) -> int:
    if getattr(args, "json", False):
        print(json.dumps(LAPO_EXECUTION_PROFILES, indent=2, ensure_ascii=False))
        return 0
    print(f"LAPO v{__version__} Execution Profiles (LAPO-side presets):")
    print(f"  Note: {LAPO_PROFILE_HELP_TEXT}")
    for key, prof in LAPO_EXECUTION_PROFILES.items():
        flags = " ".join(prof.get("strata_flags") or [])
        print(f"  - {key}: {prof['label']}")
        verified = "yes" if prof.get("verified_on_hardware") else "no"
        print(
            f"      context={prof['context_setting']} | max_gen={prof['max_gen_tokens']} | "
            f"watchdog_chars={prof['thought_watchdog_max_chars']} | "
            f"engine={prof.get('recommended_engine', 'n/a')} | verified_hw={verified}"
        )
        if prof.get("budget_caution"):
            print(f"      caution: {prof['budget_caution']}")
        if flags:
            print(f"      strata: {flags}")
    return 0


def cmd_scan_model(args: argparse.Namespace) -> int:
    """Explicit user-invoked read-only `strata scan` diagnostic."""
    cfg = RuntimeConfig(workspace_dir=Path.cwd())
    adapter = StrataAdapter(cfg)
    result = adapter.scan_model_files(args.path, timeout_s=int(getattr(args, "timeout", 30)))
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Status  : {result.get('status')} (exit={result.get('exit_code')}, parse={result.get('parse_mode')})")
        print(f"Summary : {result.get('summary')}")
        if result.get("found"):
            print("Found   : " + ", ".join(result["found"]))
        if result.get("missing"):
            print("Missing : " + ", ".join(result["missing"]))
        if result.get("optional"):
            print("Optional: " + ", ".join(result["optional"]))
    return 0
def cmd_settings(args: argparse.Namespace) -> int:
    user_settings = load_user_settings()
    payload: Dict[str, Any] = {
        "user_settings_path": str(get_user_settings_path()),
        "user_settings": user_settings.to_safe_dict(),
    }

    if getattr(args, "workspace", None):
        ws = Path(args.workspace).expanduser().resolve()
        saved = RuntimeConfig.load_project_settings(ws)
        proj_cfg = _load_workspace_config(str(ws))
        payload["project_settings_file"] = str(proj_cfg.project_settings_file)
        payload["project_settings_loaded"] = saved is not None
        payload["effective_project_config"] = proj_cfg.to_safe_dict()
        payload["snapshot_backups_root"] = str(proj_cfg.snapshot_backups_root)

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"User Settings Path : {payload['user_settings_path']}")
    print(f"Theme / Font       : {user_settings.theme} / {user_settings.font_size}pt")
    print(f"Default API URL    : {user_settings.last_api_url}")
    print(f"Default Terminal   : {user_settings.default_terminal.display_badge()} (shell={user_settings.default_terminal.shell})")
    print(f"Default Backup     : {user_settings.default_backup.display_badge()} (storage={user_settings.default_backup.storage_mode})")

    if "effective_project_config" in payload:
        proj_dict = payload["effective_project_config"]
        term = TerminalConfig.from_dict(proj_dict.get("terminal"))
        bkp = BackupConfig.from_dict(proj_dict.get("backup"))
        print("-" * 60)
        print(f"Project Settings   : {payload['project_settings_file']} (saved={payload['project_settings_loaded']})")
        print(f"Terminal Profile   : {term.display_badge()} | shell={term.shell} | timeout={term.command_timeout_s}s")
        print(f"Backup Policy      : {bkp.display_badge()} | root={payload['snapshot_backups_root']}")
    return 0


def cmd_init_config(args: argparse.Namespace) -> int:
    target_dir = Path(args.directory).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = target_dir / "project.json"
    sample = {
        "workspace_dir": str(target_dir / "workspace"),
        "skills_dir": None,
        "api_base_url": DEFAULT_API_BASE_URL,
        "model_name": "",
        "context_setting": "auto",
        "compaction_threshold_pct": 0.75,
        "max_gen_tokens": 32768,
        "strip_history_reasoning": True,
        "compact_history_file_writes": True,
        "thought_watchdog_enabled": True,
        "thought_watchdog_max_chars": 32000,
        "max_compaction_summary_chars": 4000,
        "inject_ast_map_on_compaction": True,
        "strata_telemetry_enabled": True,
        "unattended_auto_verify": True,
        "tool_protocol": "auto",
        "allowed_commands": [],
        "terminal": TerminalConfig().to_dict(),
        "backup": BackupConfig().to_dict(),
        "phases": [
            {
                "name": "Phase 1: Architecture",
                "prompt": "Define core interfaces, project layout, and automated unit tests.",
                "verification_commands": [],
            },
            {
                "name": "Phase 2: Implementation & Validation",
                "prompt": "Implement core modules, run automated tests, and provide instructions to run the final result.",
                "verification_commands": [],
            },
        ],
    }
    atomic_write_json(cfg_path, sample)
    print(f"Initialized example configuration at: {cfg_path}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = _load_workspace_config(args.workspace)
    recovery = RecoveryManager(cfg)
    insp = recovery.inspect_workspace()
    lock_mgr = FileLockManager(cfg)
    bkp_mgr = BackupManager(cfg)
    snaps = bkp_mgr.list_snapshots()
    runner = TerminalRunner(cfg)
    audit_count = len(runner.read_audit_records(limit=0))

    print(f"Workspace: {cfg.workspace_dir}")
    print(f"Terminal Profile: {cfg.terminal.display_badge()} (shell={cfg.terminal.shell}, policy={cfg.terminal.locked_file_policy})")
    print(f"Terminal Audit Records: {audit_count} ({runner.audit_log_path})")
    print(f"Backup Policy: {cfg.backup.display_badge()} | Snapshots: {len(snaps)} (root={cfg.snapshot_backups_root})")
    if snaps:
        latest = snaps[0]
        print(
            f"Latest Snapshot: Phase {latest.phase_id} | {latest.date_str} {latest.time_str} | "
            f"{latest.kind} | {latest.snapshot_id}"
        )
    print(f"Existing session: {insp.has_existing_session} | Resumable: {insp.can_resume}")
    if insp.incomplete_restore:
        print(f"[ALERT] Incomplete Restore Journal: {json.dumps(insp.incomplete_restore, ensure_ascii=False)}")
    if insp.plan_id:
        print(f"Plan ID: {insp.plan_id}")
        print(f"Active Phase: {insp.active_phase_id} ({insp.active_phase_name})")
        print(f"Completed: {insp.completed_phases}/{insp.total_phases}")
        print(f"Journal Messages: {insp.journal_message_count}")
    print(f"Locked Files: {len(lock_mgr.list_locks())} | Repair Queue: {len(lock_mgr.list_repair_queue())}")
    if insp.lock_integrity_issues:
        print("Integrity Issues:")
        for issue in insp.lock_integrity_issues:
            print(f"  - {issue}")
    if insp.reason:
        print(f"Note: {insp.reason}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    cfg = _load_workspace_config(args.workspace)
    runner = TerminalRunner(cfg)
    rows = runner.read_audit_records(limit=0)

    if getattr(args, "phase", None) is not None:
        rows = [r for r in rows if int(r.get("phase_id", -1)) == int(args.phase)]
    if getattr(args, "risk", None):
        target_risk = str(args.risk).upper()
        rows = [r for r in rows if str(r.get("risk_level", "")).upper() == target_risk]

    limit = int(getattr(args, "limit", 50))
    if limit > 0:
        rows = rows[-limit:]

    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "audit_log_path": str(runner.audit_log_path),
                    "count": len(rows),
                    "records": rows,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    print(f"Terminal Audit Log: {runner.audit_log_path}")
    print(f"Matching Records  : {len(rows)}")
    if not rows:
        print("No terminal audit entries found.")
        return 0

    for r in rows:
        ts = str(r.get("timestamp", ""))[:19].replace("T", " ")
        phase_id = r.get("phase_id", "?")
        profile = r.get("profile", "?")
        risk = r.get("risk_level", "LOW")
        decision = r.get("approval_decision", "?")
        rc = r.get("exit_code", "?")
        cmd = str(r.get("command", ""))[:120]
        flags = []
        if r.get("timed_out"):
            flags.append("TIMEOUT")
        if r.get("stopped_by_user"):
            flags.append("STOPPED")
        if r.get("process_tree_killed"):
            flags.append("TREE_KILLED")
        flag_str = f" [{'|'.join(flags)}]" if flags else ""
        print(f"  - [{ts}] P{phase_id} | {profile} | risk={risk} | {decision} | exit={rc}{flag_str} :: {cmd}")
    return 0


def cmd_backups(args: argparse.Namespace) -> int:
    cfg = _load_workspace_config(args.workspace)
    bkp_mgr = BackupManager(cfg)
    snaps = bkp_mgr.list_snapshots(phase_id=args.phase)
    incomplete = bkp_mgr.inspect_incomplete_restore()
    total_bytes = bkp_mgr.compute_total_backup_bytes()

    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "backup_root": str(bkp_mgr.backup_root),
                    "total_bytes": total_bytes,
                    "incomplete_restore": incomplete,
                    "snapshots": [s.to_dict() for s in snaps],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    print(f"Backup Root : {bkp_mgr.backup_root}")
    print(f"Total Size  : {total_bytes / (1024 * 1024):.2f} MB | Snapshots: {len(snaps)}")
    if incomplete is not None:
        print(
            f"[ALERT] Incomplete Restore detected: target='{incomplete.get('snapshot_id')}', "
            f"pre_rollback='{incomplete.get('pre_rollback_id')}'"
        )
    if not snaps:
        print("No snapshots found.")
        return 0

    for s in snaps:
        print(
            f"  - Phase {s.phase_id} | {s.date_str} {s.time_str} | {s.kind} | "
            f"{s.file_count} files ({s.total_bytes / 1024:.1f} KB) | {s.snapshot_id}"
        )
        if s.note:
            print(f"      note: {s.note}")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    cfg = _load_workspace_config(args.workspace)
    bkp_mgr = BackupManager(cfg)
    preview = bkp_mgr.preview_restore(args.snapshot)
    action_label = "ROLL-FORWARD" if preview.direction == "rollforward" else "ROLLBACK"

    json_mode = bool(getattr(args, "json", False))
    preview_only = bool(getattr(args, "preview_only", False))
    skip_confirm = bool(getattr(args, "yes", False))
    delete_new = not bool(getattr(args, "keep_new_files", False))

    if json_mode and preview_only:
        print(json.dumps(preview.to_dict(), indent=2, ensure_ascii=False))
        return 0

    if not (json_mode and skip_confirm):
        print(
            f"=== {action_label} Preview: Phase {preview.phase_id} | "
            f"{preview.date_str} {preview.time_str} ({preview.kind}) ==="
        )
        print(f"Snapshot ID        : {preview.snapshot_id}")
        print(f"Files to overwrite : {len(preview.files_to_overwrite)}")
        for p in preview.files_to_overwrite:
            print(f"  ~ {p}")
        print(f"Files to restore   : {len(preview.files_to_restore)}")
        for p in preview.files_to_restore:
            print(f"  + {p}")
        action_lbl = "to delete" if delete_new else "kept (--keep-new-files)"
        print(f"Extra files ({action_lbl}): {len(preview.files_to_delete)}")
        for p in preview.files_to_delete:
            print(f"  - {p}")
        print(f"Notice: {preview.external_side_effects_notice}")

    if preview_only:
        return 0

    if not skip_confirm:
        ans = input(
            f"\nProceed with journaled {action_label} (creates automatic pre_rollback safety snapshot first)? [y/N]: "
        ).strip().lower()
        if ans not in ("y", "yes"):
            print(f"{action_label} canceled.")
            return 0

    outcome = bkp_mgr.restore_snapshot(
        args.snapshot,
        delete_new_files=delete_new,
        create_pre_rollback=True,
        allow_incomplete_recovery=bool(getattr(args, "recover_incomplete", False)),
    )
    if json_mode:
        print(json.dumps(outcome.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            f"\n{action_label} completed: '{outcome.snapshot_id}' | "
            f"overwritten={outcome.overwritten_count}, restored={outcome.restored_count}, "
            f"deleted={outcome.deleted_count}, verified_sha256={outcome.verified_hashes}, "
            f"pre_rollback={outcome.pre_rollback_id}"
        )
    return 0


def cmd_delete_backup(args: argparse.Namespace) -> int:
    cfg = _load_workspace_config(args.workspace)
    bkp_mgr = BackupManager(cfg)
    target_ids: List[str] = list(args.snapshot)

    by_id = {s.snapshot_id: s for s in bkp_mgr.list_snapshots()}
    missing = [sid for sid in target_ids if sid.strip().replace("\\", "/").strip("/") not in by_id]
    if missing:
        print(f"[ERROR] Snapshot(s) not found: {missing}")
        return 1

    canonical_ids = [sid.strip().replace("\\", "/").strip("/") for sid in target_ids]
    if not getattr(args, "yes", False):
        print(f"=== Permanent Backup Deletion ({len(canonical_ids)} backup(s)) ===")
        for cid in canonical_ids:
            rec = by_id[cid]
            print(
                f"  x Phase {rec.phase_id} | {rec.date_str} {rec.time_str} | {rec.kind} | "
                f"{rec.total_bytes / 1024:.1f} KB | {rec.snapshot_id}"
            )
        ans = input(
            "\nPermanently delete these backup(s) and all their metadata from disk? [y/N]: "
        ).strip().lower()
        if ans not in ("y", "yes"):
            print("Deletion canceled.")
            return 0

    results = bkp_mgr.delete_snapshots(canonical_ids)
    total_freed = sum(int(r.get("freed_bytes", 0)) for r in results)

    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "deleted_count": len(results),
                    "total_freed_bytes": total_freed,
                    "deleted": results,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"Permanently deleted {len(results)} backup(s) and freed {total_freed / 1024:.1f} KB.")
    return 0


def cmd_request(args: argparse.Namespace) -> int:
    req = publish_live_request_file(
        workspace_dir=Path(args.workspace),
        prompt=args.prompt,
        phase=args.phase,
    )
    print(f"Published live request '{req.request_id}' targeting phase '{req.phase}' -> user_request.json")
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    cfg = RuntimeConfig(workspace_dir=Path(args.workspace))
    lock_mgr = FileLockManager(cfg)
    obligation = lock_mgr.unlock_for_repair(args.file, reason=args.reason)
    print(
        f"Unlocked '{obligation.path}' (owner Phase {obligation.owner_phase_id}). "
        "It has been added to repair_queue.json and will be re-verified before phase closure."
    )
    return 0


def cmd_run_or_resume(args: argparse.Namespace, is_resume: bool) -> int:
    cfg, phases = _load_config_from_args(args)
    print(
        f"[CLI] Terminal Profile: {cfg.terminal.display_badge()} (shell={cfg.terminal.shell}) | "
        f"Backup: {cfg.backup.display_badge()} -> {cfg.snapshot_backups_root}",
        flush=True,
    )
    bus = EventBus()
    bus.subscribe(CliEventPrinter(total_phases=len(phases) if phases else None))

    interactive = not getattr(args, "non_interactive", False)
    orch = ProjectOrchestrator(
        config=cfg,
        event_bus=bus,
        approval_callback=_cli_manual_approval if interactive else None,
        final_review_callback=_cli_final_review if interactive else None,
        terminal_approval_callback=_cli_terminal_approval if interactive else None,
    )

    if getattr(args, "smoke_test", False):
        res = orch.run_smoke_test()
        print("\n=== REAL-SERVER SMOKE TEST PASSED ===")
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    def _sig_handler(_signum: int, _frame: Any) -> None:
        print("\n[CLI] Interrupt received; saving state cleanly...")
        orch.stop()

    signal.signal(signal.SIGINT, _sig_handler)

    if not is_resume:
        if getattr(args, "interactive_phases", False) or not phases:
            phases = _interactive_phase_wizard()
        recovery = RecoveryManager(cfg)
        insp = recovery.inspect_workspace()
        if insp.incomplete_restore is not None:
            print(f"[CLI ERROR] {insp.reason}")
            return 2
        if insp.has_existing_session:
            if getattr(args, "fresh", False):
                archived = recovery.archive_previous_session()
                print(f"[CLI] Archived previous session to {archived}")
            elif interactive:
                ans = input(
                    f"\nExisting session detected (Phase {insp.active_phase_id}/{insp.total_phases}). "
                    "[R] Resume | [F] Archive & Start Fresh | [Q] Quit: "
                ).strip().lower()
                if ans in ("r", "resume"):
                    is_resume = True
                elif ans in ("f", "fresh"):
                    archived = recovery.archive_previous_session()
                    print(f"[CLI] Archived previous session to {archived}")
                else:
                    return 0

    outcome = orch.run(
        raw_phases=None if is_resume else phases,
        resume=is_resume,
        max_turns=cfg.max_turns,
    )
    print(f"\nFinal JSON Report: {outcome['report_json_path']}")
    print(f"Final Markdown Report: {outcome['report_md_path']}")
    return 0 if outcome.get("finished") else 2