"""
Interactive CLI callbacks, phase wizard, and shared CLI/workspace configuration
loading helpers for LAPO.
"""

from __future__ import annotations
import os
import re

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import LAPO_EXECUTION_PROFILES, STRATA_HOTROD_PROFILES, RuntimeConfig
from lapo.core.terminal_runner import TerminalApprovalRequest
from lapo.events import EventType, OrchestratorEvent
from lapo.models import PhaseDefinition, VerificationSuiteResult, read_json_safe


def _cli_event_printer(evt: OrchestratorEvent) -> None:
    if evt.type in (EventType.THINKING_DELTA, EventType.CONTENT_DELTA):
        sys.stdout.write(evt.message)
        sys.stdout.flush()
    else:
        print(f"\n[{evt.type.value.upper()}] {evt.message}", flush=True)

def _set_terminal_title(title: str) -> None:
    """Best-effort update of the terminal/console window title."""
    try:
        if os.name == "nt":
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        elif sys.stdout.isatty():
            sys.stdout.write(f"\x1b]0;{title}\x07")
            sys.stdout.flush()
    except Exception:
        pass
class CliEventPrinter:
    """Stateful CLI event printer showing the active phase badge and updating terminal title."""
    _RE_ACTIVE = re.compile(r"Active\s+Phase\s+(\d+)\s*/\s*(\d+)\s*:\s*(.+)$", re.IGNORECASE)
    _RE_TRANS = re.compile(r"Transitioned\s+to\s+Phase\s+(\d+)\s*:\s*(.+)$", re.IGNORECASE)
    _RE_GENERIC = re.compile(r"Phase\s+(\d+)\s*/\s*(\d+)", re.IGNORECASE)
    def __init__(self, total_phases: int | None = None) -> None:
        self.phase_id: int | None = None
        self.total_phases: int | None = total_phases
        self.phase_name: str = ""
        if total_phases:
            _set_terminal_title(f"LAPO | Starting ({total_phases} phases)")
    def _update_phase_from_event(self, evt: OrchestratorEvent) -> None:
        msg = str(evt.message or "").strip()
        data = evt.data if isinstance(evt.data, dict) else {}
        updated = False
        if "total_phases" in data and isinstance(data["total_phases"], int):
            self.total_phases = data["total_phases"]
        if "next_phase_id" in data and isinstance(data["next_phase_id"], int):
            self.phase_id = data["next_phase_id"]
            self.phase_name = str(data.get("next_phase_name") or self.phase_name)
            updated = True
        elif "phase_id" in data and isinstance(data["phase_id"], int):
            self.phase_id = data["phase_id"]
            self.phase_name = str(data.get("phase_name") or self.phase_name)
            updated = True
        m_act = self._RE_ACTIVE.search(msg)
        if m_act:
            self.phase_id = int(m_act.group(1))
            self.total_phases = int(m_act.group(2))
            self.phase_name = m_act.group(3).strip()
            updated = True
        else:
            m_tr = self._RE_TRANS.search(msg)
            if m_tr:
                self.phase_id = int(m_tr.group(1))
                self.phase_name = m_tr.group(2).strip()
                updated = True
            else:
                m_gen = self._RE_GENERIC.search(msg)
                if m_gen:
                    self.phase_id = int(m_gen.group(1))
                    self.total_phases = int(m_gen.group(2))
                    updated = True
        if updated and self.phase_id is not None:
            badge = f"P{self.phase_id}/{self.total_phases}" if self.total_phases else f"P{self.phase_id}"
            title = f"LAPO | {badge}: {self.phase_name}" if self.phase_name else f"LAPO | {badge}"
            _set_terminal_title(title)
    def _phase_suffix(self) -> str:
        if self.phase_id is None:
            return ""
        if self.total_phases:
            return f"-P{self.phase_id}/{self.total_phases}"
        return f"-P{self.phase_id}"
    def __call__(self, evt: OrchestratorEvent) -> None:
        if evt.type == EventType.PHASE_CHANGED:
            self._update_phase_from_event(evt)
        if evt.type in (EventType.THINKING_DELTA, EventType.CONTENT_DELTA):
            sys.stdout.write(evt.message)
            sys.stdout.flush()
        else:
            tag = f"{evt.type.value.upper()}{self._phase_suffix()}"
            print(f"\n[{tag}] {evt.message}", flush=True)


def _interactive_phase_wizard() -> List[Dict[str, Any]]:
    print("\n=== LAPO Interactive Phase Builder ===")
    phases: List[Dict[str, Any]] = []
    idx = 1

    while True:
        print(f"\n--- Phase {idx} ---")
        name = input(f"Phase {idx} name [Phase {idx}]: ").strip() or f"Phase {idx}"

        print("Enter Phase prompt (type a single line with `END` to finish this prompt):")
        prompt_lines: List[str] = []
        while True:
            line = input()
            if line.strip() == "END":
                break
            prompt_lines.append(line)
        prompt = "\n".join(prompt_lines).strip()
        if not prompt:
            print("Prompt cannot be empty. Please re-enter this phase.")
            continue

        cmds_raw = input("Verification commands (optional, separate multiple with ';;'): ").strip()
        cmds = [c.strip() for c in cmds_raw.split(";;") if c.strip()] if cmds_raw else []

        phases.append(
            {
                "name": name,
                "prompt": prompt,
                "verification_commands": cmds,
            }
        )

        while True:
            choice = input("\n[A] Add another phase | [F] Finish phases input: ").strip().lower()
            if choice in ("a", "add"):
                idx += 1
                break
            if choice in ("f", "finish"):
                print(f"\nLocked in {len(phases)} phase(s).")
                return phases
            print("Please enter 'A' or 'F'.")


def _cli_manual_approval(phase: PhaseDefinition, suite: VerificationSuiteResult) -> Tuple[bool, str]:
    print(f"\n================ MANUAL APPROVAL REQUIRED (Phase {phase.id}: {phase.name}) ================")
    print(f"Modified files: {phase.created_or_modified_files}")
    ans = input("Approve and lock this phase? [y/N]: ").strip().lower()
    if ans in ("y", "yes"):
        return True, "Approved via CLI"
    note = input("Enter revision feedback for the model: ").strip()
    return False, note or "User requested revisions."


def _cli_final_review(report: Dict[str, Any], md_text: str) -> Tuple[bool, bool]:
    print("\n" + "=" * 72)
    print(md_text)
    print("=" * 72)
    approved = input("Do you approve the final project outputs? [y/N]: ").strip().lower() in ("y", "yes")
    if not approved:
        return False, False
    unload = input("Send UNLOAD request to local model server now (if supported)? [y/N]: ").strip().lower() in ("y", "yes")
    return True, unload


def _cli_terminal_approval(req: TerminalApprovalRequest) -> Tuple[bool, str]:
    print("\n" + "=" * 72)
    print(f"[TERMINAL APPROVAL REQUIRED] Risk: {req.risk_level} | Shell: {req.shell} | Phase: {req.phase_id}")
    print(f"Working Dir : {req.cwd}")
    print(f"Timeout     : {req.timeout_s}s")
    print(f"Command     :\n  {req.command}")
    if req.risk_reasons:
        print("Risk Warnings:")
        for reason in req.risk_reasons:
            print(f"  ! {reason}")
    print("=" * 72)
    ans = input("Approve and execute this command? [y/N]: ").strip().lower()
    if ans in ("y", "yes"):
        return True, "Approved via CLI"
    note = input("Optional denial reason (Enter to skip): ").strip()
    return False, note or "Denied via CLI"


def _load_workspace_config(workspace: str) -> RuntimeConfig:
    ws = Path(workspace).expanduser().resolve()
    saved_proj = RuntimeConfig.load_project_settings(ws)
    if isinstance(saved_proj, dict):
        merged = dict(saved_proj)
        merged["workspace_dir"] = str(ws)
        return RuntimeConfig.from_dict(merged)
    return RuntimeConfig(workspace_dir=ws)


def _load_config_from_args(args: argparse.Namespace) -> Tuple[RuntimeConfig, Optional[List[Dict[str, Any]]]]:
    file_data: Dict[str, Any] = {}
    phases: Optional[List[Dict[str, Any]]] = None

    # 1. Load saved per-project settings from workspace if present (lowest file precedence)
    ws_arg = getattr(args, "workspace", None)
    if ws_arg and not getattr(args, "config", None):
        saved_proj = RuntimeConfig.load_project_settings(Path(ws_arg))
        if isinstance(saved_proj, dict):
            file_data.update(saved_proj)

    # 2. Explicit --config JSON overrides saved workspace settings
    if getattr(args, "config", None):
        cfg_path = Path(args.config).expanduser().resolve()
        raw = read_json_safe(cfg_path)
        if not isinstance(raw, dict):
            raise RuntimeError(f"Could not read JSON config file: {cfg_path}")
        file_data = dict(raw)
        if isinstance(raw.get("phases"), list):
            phases = raw["phases"]

    if getattr(args, "phases_file", None):
        p_path = Path(args.phases_file).expanduser().resolve()
        raw_p = read_json_safe(p_path)
        if isinstance(raw_p, list):
            phases = raw_p
        elif isinstance(raw_p, dict) and isinstance(raw_p.get("phases"), list):
            phases = raw_p["phases"]
        else:
            raise RuntimeError(f"Invalid phases JSON file: {p_path}")

    profile_name = getattr(args, "profile", None)
    if profile_name:
        prof = LAPO_EXECUTION_PROFILES.get(profile_name)
        if not prof:
            raise RuntimeError(f"Unknown LAPO Execution Profile: {profile_name}")
        file_data["context_setting"] = prof["context_setting"]
        file_data["max_gen_tokens"] = prof["max_gen_tokens"]
        file_data["thought_watchdog_enabled"] = True
        file_data["thought_watchdog_max_chars"] = prof["thought_watchdog_max_chars"]

    # Direct scalar CLI overrides
    direct_value_map = (
        ("workspace", "workspace_dir"),
        ("skills", "skills_dir"),
        ("url", "api_base_url"),
        ("api_key", "api_key"),
        ("model", "model_name"),
        ("context", "context_setting"),
        ("tool_protocol", "tool_protocol"),
        ("primary_proxy", "primary_proxy"),
        ("fallback_proxy", "fallback_proxy"),
    )
    for arg_attr, cfg_key in direct_value_map:
        val = getattr(args, arg_attr, None)
        if val:
            file_data[cfg_key] = val

    nullable_value_map = (
        ("compaction_pct", "compaction_threshold_pct"),
        ("max_gen_tokens", "max_gen_tokens"),
        ("thought_watchdog_max_chars", "thought_watchdog_max_chars"),
        ("max_compaction_summary_chars", "max_compaction_summary_chars"),
        ("max_turns", "max_turns"),
        ("max_elapsed_seconds", "max_elapsed_seconds"),
        ("max_errors", "max_errors"),
        ("max_same_file_edits", "max_same_file_edits"),
        ("max_read_probe_streak", "max_read_probe_streak"),
        ("seed", "seed"),
        ("temperature", "temperature"),
    )
    for arg_attr, cfg_key in nullable_value_map:
        val = getattr(args, arg_attr, None)
        if val is not None:
            file_data[cfg_key] = val

    flag_overrides = (
        ("manual_approval", "unattended_auto_verify", False),
        ("route_api_via_proxy", "route_api_via_proxy", True),
        ("no_auto_install_deps", "auto_install_deps", False),
        ("no_thought_watchdog", "thought_watchdog_enabled", False),
        ("keep_history_reasoning", "strip_history_reasoning", False),
        ("no_compact_writes", "compact_history_file_writes", False),
        ("no_ast_map", "inject_ast_map_on_compaction", False),
        ("no_strata_telemetry", "strata_telemetry_enabled", False),
        ("no_auto_restore_locked_on_terminal", "auto_restore_locked_on_terminal", False),
        ("qwen4_sampling_profile", "qwen4_sampling_profile", True),
        ("strata_qwen4_effort_opt_in", "strata_qwen4_effort_opt_in", True),
    )
    for arg_attr, cfg_key, target_val in flag_overrides:
        if getattr(args, arg_attr, False):
            file_data[cfg_key] = target_val

    # 3. Structured TerminalConfig overrides (shared GUI/CLI validation)
    if getattr(args, "reasoning_effort", None) is not None:
        file_data["reasoning_effort"] = args.reasoning_effort
    if getattr(args, "reasoning_budget_tokens", None) is not None:
        file_data["reasoning_budget_tokens"] = args.reasoning_budget_tokens
    term_data: Dict[str, Any] = dict(file_data.get("terminal")) if isinstance(file_data.get("terminal"), dict) else {}
    if getattr(args, "terminal_profile", None):
        term_data["profile"] = args.terminal_profile
    if getattr(args, "acknowledge_trusted_full_access", False):
        term_data["trusted_full_access_acknowledged"] = True
    if getattr(args, "terminal_shell", None):
        term_data["shell"] = args.terminal_shell
    if getattr(args, "terminal_timeout", None) is not None:
        term_data["command_timeout_s"] = args.terminal_timeout
    if getattr(args, "no_redact_secrets", False):
        term_data["redact_secrets"] = False
    if getattr(args, "locked_file_policy", None):
        term_data["locked_file_policy"] = args.locked_file_policy
    if term_data:
        file_data["terminal"] = term_data

    # 4. Structured BackupConfig overrides (shared GUI/CLI validation)
    bkp_data: Dict[str, Any] = dict(file_data.get("backup")) if isinstance(file_data.get("backup"), dict) else {}
    if getattr(args, "no_backup", False):
        bkp_data["enabled"] = False
    if getattr(args, "no_phase_milestone_backup", False):
        bkp_data["milestone_on_phase_end"] = False
    if getattr(args, "no_periodic_backup", False):
        bkp_data["periodic_enabled"] = False
    if getattr(args, "backup_interval", None) is not None:
        bkp_data["periodic_interval_value"] = args.backup_interval
    if getattr(args, "backup_unit", None):
        bkp_data["periodic_interval_unit"] = args.backup_unit
    if getattr(args, "backup_storage", None):
        bkp_data["storage_mode"] = args.backup_storage
    if getattr(args, "backup_dir", None):
        bkp_data["storage_mode"] = "custom"
        bkp_data["custom_backup_dir"] = args.backup_dir
    if getattr(args, "backup_max_periodic", None) is not None:
        bkp_data["max_periodic_per_phase"] = args.backup_max_periodic
    if getattr(args, "backup_disk_warning_mb", None) is not None:
        bkp_data["disk_warning_mb"] = args.backup_disk_warning_mb
    if getattr(args, "backup_max_total_mb", None) is not None:
        bkp_data["max_total_mb"] = args.backup_max_total_mb
    if bkp_data:
        file_data["backup"] = bkp_data

    # 5. Structured LayaConfig overrides (v1.5.0 Experiment C — optional)
    laya_data: Dict[str, Any] = dict(file_data.get("laya")) if isinstance(file_data.get("laya"), dict) else {}
    if getattr(args, "laya_mode", None):
        laya_data["mode"] = args.laya_mode
    if getattr(args, "laya_url", None):
        laya_data["base_url"] = args.laya_url
    if getattr(args, "laya_timeout", None) is not None:
        laya_data["timeout_s"] = args.laya_timeout
    if getattr(args, "laya_token", None):
        laya_data["token"] = args.laya_token
    if getattr(args, "laya_auto_start", False):
        laya_data["auto_start"] = True
    if getattr(args, "laya_sidecar_python", None):
        laya_data["sidecar_python"] = args.laya_sidecar_python
    if getattr(args, "laya_sidecar_script", None):
        laya_data["sidecar_script"] = args.laya_sidecar_script
    if getattr(args, "laya_calibration", None):
        laya_data["calibration_path"] = args.laya_calibration
    if getattr(args, "laya_apply_reasoning", False):
        laya_data["apply_reasoning_control"] = True
    if getattr(args, "laya_block_destructive", False):
        laya_data["block_destructive"] = True
    if getattr(args, "laya_allow_certain_review", False):
        laya_data["allow_certain_review_effort"] = True
    if getattr(args, "laya_skip_clean_ps_post", False):
        laya_data["skip_clean_ps_post"] = True
    if laya_data:
        file_data["laya"] = laya_data

    cfg = RuntimeConfig.from_dict(file_data)
    return cfg, phases
