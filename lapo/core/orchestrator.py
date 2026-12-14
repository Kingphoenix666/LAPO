"""
Shared autonomous orchestration engine used identically by Desktop GUI and Terminal CLI.
Delegates phase completion (`phase_gate.py`), history/stall guards (`orchestrator_guards.py`),
session lifecycle (`orchestrator_session.py`), and per-turn execution (`turn_executor.py`).
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from lapo.adapters.strata_adapter import (
    ENGINE_TERMINATED,
    EngineTerminatedError,
    StrataAdapter,
)
from lapo.config import RuntimeConfig
from lapo.core.backup_manager import BackupManager
from lapo.core.compaction_manager import CompactionManager
from lapo.core.context_manager import ContextManager
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.live_request_manager import LiveRequestManager
from lapo.core.orchestrator_guards import (
    ANTI_THRASHING_EXEMPT_PREFIXES,
    build_truncated_json_recovery_message,
    is_substantive_path,
    record_edit_and_check_thrashing,
    sanitize_assistant_message_for_history,
    sanitize_assistant_message_with_metrics,
    update_read_probe_stall,
)
from lapo.core.orchestrator_session import (
    arm_in_stream_compaction,
    build_fresh_phase_messages,
    finalize_session_reports,
    init_session_messages,
    inject_live_requests_if_any,
)
from lapo.core.phase_gate import execute_phase_completion_gate
from lapo.supervision import LayaSupervisor
from lapo.core.phase_manager import PhaseManager
from lapo.core.recovery_manager import RecoveryManager
from lapo.core.terminal_runner import TerminalApprovalCallback
from lapo.core.turn_executor import (
    compute_effective_post_tokens,
    handle_non_tool_turn,
    handle_tool_turn,
    handle_watchdog_interruption,
)
from lapo.core.usage_ledger import UsageLedger
from lapo.core.verification_manager import VerificationManager
from lapo.core.multimodal import VISION_UNAVAILABLE, VISION_UNKNOWN
from lapo.core.verification_cache import VisualEvidenceStore, build_model_cache_identity
from lapo.events import EventBus, EventType
from lapo.models import atomic_write_json, read_json_safe
from lapo.models import PhaseDefinition, VerificationSuiteResult, resolve_reasoning_policy, utc_now_iso
from lapo.tools.inline_file_writer import extract_text_tool_calls
from lapo.tools.workspace_tools import TOOLS_SCHEMA, WorkspaceTools


ManualApprovalCallback = Callable[[PhaseDefinition, VerificationSuiteResult], Tuple[bool, str]]
FinalReviewCallback = Callable[[Dict[str, Any], str], Tuple[bool, bool]]


class ProjectOrchestrator:
    """Single source of truth for LAPO project execution across GUI and CLI."""

    ANTI_THRASHING_EXEMPT_PREFIXES: Tuple[str, ...] = ANTI_THRASHING_EXEMPT_PREFIXES

    def __init__(
        self,
        config: RuntimeConfig,
        event_bus: Optional[EventBus] = None,
        approval_callback: Optional[ManualApprovalCallback] = None,
        final_review_callback: Optional[FinalReviewCallback] = None,
        terminal_approval_callback: Optional[TerminalApprovalCallback] = None,
    ) -> None:
        self.config = config
        self.events = event_bus or EventBus()
        self.approval_callback = approval_callback
        self.final_review_callback = final_review_callback
        self.terminal_approval_callback = terminal_approval_callback
        self.config.ensure_orchestrator_dirs()

        self.adapter = StrataAdapter(config, event_bus=self.events)
        self.phase_manager = PhaseManager(config)
        self.lock_manager = FileLockManager(config, event_bus=self.events)
        self.laya_supervisor = LayaSupervisor(config.laya, logs_dir=config.logs_dir, event_bus=self.events)
        self.verification_manager = VerificationManager(
            config, event_bus=self.events, laya_supervisor=self.laya_supervisor
        )
        self.live_request_manager = LiveRequestManager(config, event_bus=self.events)
        self.recovery_manager = RecoveryManager(config)
        self.backup_manager = BackupManager(config, event_bus=self.events)
        self.usage_ledger = UsageLedger(config)
        self.context_manager = ContextManager(config, self.adapter)
        self.compaction_manager = CompactionManager(
            phase_manager=self.phase_manager,
            lock_manager=self.lock_manager,
            verification_manager=self.verification_manager,
            live_request_manager=self.live_request_manager,
            recovery_manager=self.recovery_manager,
            usage_ledger=self.usage_ledger,
            event_bus=self.events,
        )

        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._pause_event.set()
        self._running = False

        self.tools = WorkspaceTools(
            config=config,
            lock_manager=self.lock_manager,
            verification_manager=self.verification_manager,
            event_bus=self.events,
            get_active_phase_id=lambda: self.phase_manager.get_active_phase().id,
            get_active_verification_commands=lambda: list(self.phase_manager.get_active_phase().verification_commands),
            on_file_modified=self.phase_manager.record_modified_file,
            on_complete_phase=self._handle_complete_phase_gate,
            on_busy_start=self.backup_manager.begin_busy,
            on_busy_end=self.backup_manager.end_busy,
            stop_event=self._stop_event,
            terminal_approval_callback=self.terminal_approval_callback,
            get_vision_capability=lambda: getattr(self.adapter, "vision_capability", VISION_UNKNOWN),
            on_visual_check_skipped=self.record_unverified_visual_task,
            get_active_modified_files=self._get_active_modified_files,
            get_is_final_phase=self._is_active_phase_final,
            get_model_name=lambda: self.config.model_name,
            lookup_visual_evidence=self._lookup_visual_evidence,
            on_image_attached=self._record_pending_visual_attachment,
            get_active_phase_mode=lambda: getattr(self.phase_manager.get_active_phase(), "phase_mode", "implement"),
            get_active_report_paths=lambda: list(getattr(self.phase_manager.get_active_phase(), "report_paths", []) or []),
            on_audit_violation=self._record_audit_violation,
        )

        self._phase_transitioned_this_turn = False
        self._project_finished = False
        self._messages: List[Dict[str, Any]] = []
        self._system_prompt: str = ""
        self._unverified_visual_tasks: List[Dict[str, Any]] = []
        self._unverified_visual_path = self.config.orchestrator_dir / "unverified_visual_checks.json"
        self.visual_evidence_store = VisualEvidenceStore(self.config.orchestrator_dir / "visual_evidence.json")
        self._turn_attached_images: List[Dict[str, Any]] = []
        self._last_passed_checks_fp: Optional[str] = None
        self._audit_seen_probes: set = set()
        self._audit_total_probes: int = 0
        self._audit_violations: List[Dict[str, Any]] = []

    def _get_active_modified_files(self) -> List[str]:
        try:
            return list(self.phase_manager.get_active_phase().created_or_modified_files)
        except Exception:
            return []

    def _is_active_phase_final(self) -> Optional[bool]:
        plan = getattr(self.phase_manager, "plan", None)
        if plan is None:
            return None
        try:
            active = self.phase_manager.get_active_phase()
            rem = [p.id for p in plan.phases if p.id not in plan.completed_phase_ids and p.id != active.id]
            return len(rem) == 0
        except Exception:
            return None

    def _current_visual_model_identity(self, model_name_override: Optional[str] = None) -> str:
        model_id = (model_name_override or self.config.model_name or "").strip()
        meta = getattr(self.adapter, "last_model_metadata", None)
        rev = meta.get("revision") if isinstance(meta, dict) else None
        quant = meta.get("quantization") if isinstance(meta, dict) else None
        return build_model_cache_identity(
            self.config.api_base_url,
            model_id,
            revision=rev,
            quantization=quant,
        )
    def _lookup_visual_evidence(self, sha256: str, task: str, model_name: str) -> Optional[Dict[str, Any]]:
        ident = self._current_visual_model_identity(model_name)
        return self.visual_evidence_store.lookup(sha256, task, ident)

    def _record_audit_violation(self, violation: Dict[str, Any]) -> None:
        self._audit_violations.append(violation)

    def _record_pending_visual_attachment(self, attachment: Dict[str, Any]) -> None:
        self._turn_attached_images.append(
            {
                "source": attachment.get("source", "workspace"),
                "path": attachment.get("path", ""),
                "question": attachment.get("question", ""),
                "sha256": attachment.get("sha256", ""),
            }
        )
    def _load_unverified_visual_tasks(self) -> None:
        raw = read_json_safe(self._unverified_visual_path, default=[])
        self._unverified_visual_tasks = list(raw) if isinstance(raw, list) else []
    def record_unverified_visual_task(self, entry: Dict[str, Any]) -> None:
        try:
            active = self.phase_manager.get_active_phase()
            phase_id = active.id
            phase_name = active.name
        except Exception:
            phase_id = 0
            phase_name = ""
        item = {
            "phase_id": int(entry.get("phase_id") or phase_id),
            "phase_name": str(entry.get("phase_name") or phase_name),
            "source": str(entry.get("source") or "workspace"),
            "path": str(entry.get("path") or ""),
            "question": str(entry.get("question") or ""),
            "sha256": str(entry.get("sha256") or ""),
            "reason": str(entry.get("reason") or "vision_unavailable"),
            "status": str(entry.get("status") or "unverified_vision_unavailable"),
            "model": self.config.model_name,
            "timestamp": utc_now_iso(),
        }
        dedup_key = (item["phase_id"], item["source"], item["path"], item["reason"])
        for existing in self._unverified_visual_tasks:
            ek = (
                int(existing.get("phase_id") or 0),
                str(existing.get("source") or "workspace"),
                str(existing.get("path") or ""),
                str(existing.get("reason") or ""),
            )
            if ek == dedup_key:
                existing.update(item)
                break
        else:
            self._unverified_visual_tasks.append(item)
        try:
            atomic_write_json(self._unverified_visual_path, self._unverified_visual_tasks)
        except Exception:
            pass

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_paused(self) -> bool:
        return not self._pause_event.is_set()

    def pause(self) -> None:
        self._pause_event.clear()
        self.events.emit(EventType.STATUS, "Paused by user.", level="warning")

    def resume(self) -> None:
        self._pause_event.set()
        self.events.emit(EventType.STATUS, "Resumed execution.", level="info")

    def stop(self) -> None:
        self._stop_event.set()
        self._pause_event.set()
        self.events.emit(EventType.STATUS, "Stopping and saving state...", level="warning")

    def _wait_if_paused(self) -> bool:
        while not self._pause_event.is_set():
            if self._stop_event.is_set():
                return False
            time.sleep(0.15)
        return not self._stop_event.is_set()

    def _maybe_run_periodic_backup(self) -> None:
        if not self.config.backup.enabled or not self.config.backup.periodic_enabled or self.backup_manager.is_busy:
            return
        try:
            active_id = self.phase_manager.get_active_phase().id
            if self.backup_manager.flush_pending_periodic() is None:
                self.backup_manager.check_and_run_periodic_if_due(active_id)
        except Exception as err:
            self.events.emit(EventType.BACKUP_WARNING, f"[BACKUP WARNING] Periodic snapshot skipped: {err}", level="warning")
    def apply_live_settings(self, updated: RuntimeConfig) -> List[str]:
        """Hot-reload safe runtime policies in-place while a session is running."""
        changes: List[str] = []
        live_scalar_attrs = (
            "primary_proxy",
            "fallback_proxy",
            "route_api_via_proxy",
            "read_timeout_s",
            "connect_timeout_s",
            "stream_timeout_s",
            "max_retries",
            "auto_unload_on_finish",
            "strip_history_reasoning",
            "compact_history_file_writes",
            "write_compaction_min_chars",
            "inject_ast_map_on_compaction",
            "strata_telemetry_enabled",
            "unattended_auto_verify",
            "auto_install_deps",
            "auto_restore_locked_on_terminal",
            "max_same_file_edits",
            "max_read_probe_streak",
            "thought_watchdog_enabled",
            "thought_watchdog_max_chars",
            "max_compaction_summary_chars",
            "max_turns",
            "max_elapsed_seconds",
            "max_errors",
        )
        for attr in live_scalar_attrs:
            if hasattr(self.config, attr) and hasattr(updated, attr):
                old_val = getattr(self.config, attr)
                new_val = getattr(updated, attr)
                if old_val != new_val:
                    setattr(self.config, attr, new_val)
                    changes.append(f"{attr}={new_val!r}")
        if hasattr(self.config, "allowed_commands") and hasattr(updated, "allowed_commands"):
            if list(self.config.allowed_commands) != list(updated.allowed_commands):
                self.config.allowed_commands = list(updated.allowed_commands)
                changes.append(f"allowed_commands({len(self.config.allowed_commands)})")
        old_term_profile = self.config.terminal.profile
        term_attrs = (
            "profile",
            "trusted_full_access_acknowledged",
            "shell",
            "command_timeout_s",
            "locked_file_policy",
            "redact_secrets",
        )
        for attr in term_attrs:
            if hasattr(self.config.terminal, attr) and hasattr(updated.terminal, attr):
                old_val = getattr(self.config.terminal, attr)
                new_val = getattr(updated.terminal, attr)
                if old_val != new_val:
                    setattr(self.config.terminal, attr, new_val)
                    changes.append(f"terminal.{attr}={new_val!r}")
        if old_term_profile != self.config.terminal.profile and self.config.terminal.profile != "approved_full_access":
            term_runner = getattr(self.verification_manager, "terminal_runner", None)
            if term_runner is not None and hasattr(term_runner, "clear_low_risk_auto_approve"):
                term_runner.clear_low_risk_auto_approve()
        backup_attrs = (
            "enabled",
            "milestone_on_phase_end",
            "periodic_enabled",
            "periodic_interval_value",
            "periodic_interval_unit",
            "max_periodic_per_phase",
            "disk_warning_mb",
            "max_total_mb",
            "exclude_patterns",
        )
        for attr in backup_attrs:
            if hasattr(self.config.backup, attr) and hasattr(updated.backup, attr):
                old_val = getattr(self.config.backup, attr)
                new_val = getattr(updated.backup, attr)
                if old_val != new_val:
                    setattr(self.config.backup, attr, list(new_val) if isinstance(new_val, list) else new_val)
                    changes.append(f"backup.{attr}={new_val!r}")
        if hasattr(self.adapter, "refresh_network_settings"):
            try:
                self.adapter.refresh_network_settings()
            except Exception:
                pass
        if changes:
            self.events.emit(
                EventType.LOG,
                f"[LIVE SETTINGS] Applied mid-run: {', '.join(changes)}",
                data={"changes": changes},
                level="info",
            )
        return changes

    # ------------------------------------------------------------------
    # Thin Delegated Wrappers (100% backward-compatible surface)
    # ------------------------------------------------------------------
    def _handle_complete_phase_gate(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return execute_phase_completion_gate(self, args)

    def _build_fresh_phase_messages(self, continuation_report: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return build_fresh_phase_messages(self, continuation_report=continuation_report)

    def _inject_live_requests_if_any(self, messages: List[Dict[str, Any]]) -> None:
        inject_live_requests_if_any(self, messages)

    def _arm_in_stream_compaction(self, active_tokens: int, origin: str) -> None:
        arm_in_stream_compaction(self, active_tokens, origin)

    @staticmethod
    def _build_truncated_json_recovery_message(fn_name: str, err: Exception, raw_len: int, streak: int) -> str:
        return build_truncated_json_recovery_message(fn_name, err, raw_len, streak)

    @staticmethod
    def _sanitize_assistant_message_with_metrics(
        raw_msg: Dict[str, Any],
        strip_reasoning: bool = True,
        compact_file_writes: bool = True,
        inline_written: Optional[List[str]] = None,
        is_truncated_empty: bool = False,
        write_compaction_min_chars: int = 4000,
    ) -> Tuple[Dict[str, Any], int]:
        return sanitize_assistant_message_with_metrics(
            raw_msg,
            strip_reasoning=strip_reasoning,
            compact_file_writes=compact_file_writes,
            inline_written=inline_written,
            is_truncated_empty=is_truncated_empty,
            write_compaction_min_chars=write_compaction_min_chars,
        )

    @staticmethod
    def _sanitize_assistant_message_for_history(raw_msg: Dict[str, Any]) -> Dict[str, Any]:
        return sanitize_assistant_message_for_history(raw_msg)

    @classmethod
    def _is_substantive_path(cls, raw_p: str) -> bool:
        return is_substantive_path(raw_p, exempt_prefixes=cls.ANTI_THRASHING_EXEMPT_PREFIXES)

    def _record_edit_and_check_thrashing(
        self,
        file_edit_streak: Dict[str, int],
        paths: List[str],
        exempt_paths: Optional[List[str]] = None,
    ) -> Optional[str]:
        return record_edit_and_check_thrashing(
            self.config,
            self.events,
            file_edit_streak,
            paths,
            exempt_prefixes=self.ANTI_THRASHING_EXEMPT_PREFIXES,
            exempt_paths=exempt_paths,
        )

    def _update_read_probe_stall(
        self,
        *,
        read_probe_streak: int,
        checks_passed_idle: bool,
        substantive_edit: bool,
        ran_checks: bool,
        checks_passed: bool,
        tool_names: List[str],
        exempt_terminal_log_read: bool = False,
        phase_mode: str = "implement",
        is_duplicate_probe: bool = False,
        audit_total_probes: int = 0,
    ) -> Tuple[int, bool, Optional[str]]:
        return update_read_probe_stall(
            self.config,
            self.events,
            read_probe_streak=read_probe_streak,
            checks_passed_idle=checks_passed_idle,
            substantive_edit=substantive_edit,
            ran_checks=ran_checks,
            checks_passed=checks_passed,
            tool_names=tool_names,
            exempt_terminal_log_read=exempt_terminal_log_read,
            phase_mode=phase_mode,
            is_duplicate_probe=is_duplicate_probe,
            audit_total_probes=audit_total_probes,
        )

    # ------------------------------------------------------------------
    # Main Autonomous Execution Entrypoint
    # ------------------------------------------------------------------
    def _prepare_run(self, raw_phases: Optional[List[Dict[str, Any]]], resume: bool) -> Any:
        incomplete_restore = self.backup_manager.inspect_incomplete_restore()
        if incomplete_restore is not None:
            raise RuntimeError(
                "Refusing to run on an incomplete rollback state "
                f"(target='{incomplete_restore.get('snapshot_id')}', "
                f"pre_rollback='{incomplete_restore.get('pre_rollback_id')}'). "
                "Complete the restore or recover to pre_rollback first."
            )

        if resume:
            self._load_unverified_visual_tasks()
            plan = self.phase_manager.load()
            if plan is None:
                raise RuntimeError("Cannot resume: no saved phase_execution_plan.json found.")
            if plan.is_finished:
                raise RuntimeError("Saved session is already finished.")
            integrity_issues = self.lock_manager.verify_integrity()
            if integrity_issues:
                self.events.emit(
                    EventType.LOG,
                    f"[RECOVERY WARNING] Locked file integrity issues detected: {integrity_issues}",
                    level="warning",
                )
        else:
            if not raw_phases:
                raise ValueError("Cannot start a new run without phase definitions.")
            self._unverified_visual_tasks = []
            self._turn_attached_images = []
            self.visual_evidence_store.reset()
            plan = self.phase_manager.create_plan(raw_phases)

        self.events.emit(
            EventType.LOG,
            f"[NETWORK] API route: {self.adapter.api_route_summary} | "
            f"Subprocess proxies: primary={self.config.primary_proxy or 'none'}, "
            f"fallback={self.config.fallback_proxy or 'none'}",
            level="info",
        )
        self.events.emit(
            EventType.LOG,
            f"[SECURITY] Terminal: {self.config.terminal.display_badge()} "
            f"(shell={self.config.terminal.shell}, timeout={self.config.terminal.command_timeout_s}s, "
            f"lock_policy={self.config.terminal.locked_file_policy}) | "
            f"Backup: {self.config.backup.display_badge()}",
            level="warning" if self.config.terminal.profile == "trusted_full_access" else "info",
        )
        if self.config.auto_install_deps:
            self.backup_manager.begin_busy()
            try:
                self.verification_manager.bootstrap_workspace_dependencies()
            finally:
                self.backup_manager.end_busy()

        inspection = self.adapter.inspect_server()
        if inspection.engine_state == ENGINE_TERMINATED:
            raise EngineTerminatedError(f"Inference engine is {ENGINE_TERMINATED}: {inspection.error}")
        if not inspection.reachable:
            raise RuntimeError(f"Inference server unreachable at {self.config.api_base_url}: {inspection.error}")

        if not self.config.model_name and inspection.active_model_ids:
            self.config.model_name = inspection.active_model_ids[0]
        if not self.config.model_name:
            raise RuntimeError("No target model selected and server returned no active models.")

        if self.laya_supervisor.is_enabled():
            self.laya_supervisor.ensure_ready()

        self.context_manager.update_detected_capacity(inspection.detected_context_tokens)
        if (
            self.config.context_setting != "auto"
            and inspection.detected_context_tokens
            and int(self.config.context_setting) > int(inspection.detected_context_tokens)
        ):
            self.events.emit(
                EventType.LOG,
                f"[CONTEXT WARNING] Configured/profile context_setting ({self.config.context_setting:,}) "
                f"exceeds detected server context capacity ({inspection.detected_context_tokens:,}). "
                f"Using actual detected capacity ({self.context_manager.effective_ceiling:,}) for context budgeting.",
                level="warning",
            )
        start_metrics = self.adapter.fetch_strata_metrics()
        self._initial_metrics_snapshot = start_metrics
        caps_dict = inspection.capabilities.to_dict() if hasattr(inspection, "capabilities") and inspection.capabilities is not None else None
        self.usage_ledger.mark_started(
            detected_ctx=inspection.detected_context_tokens,
            engine_version=inspection.engine_version,
            strata_metrics_snapshot=start_metrics,
            component_versions=getattr(inspection, "component_versions", None),
            runtime_capabilities=caps_dict,
            metrics_fetch_diagnostic=getattr(self.adapter, "last_metrics_fetch_diagnostic", None),
            provider_category=(getattr(inspection, "server_metadata", None) or {}).get("provider_category"),
        )
        vis_cap = getattr(inspection, "vision_capability", VISION_UNKNOWN)
        vis_src = getattr(inspection, "vision_source", None) or "unknown"
        self.events.emit(
            EventType.LOG,
            f"[ENGINE] Version: {inspection.engine_version or 'unknown'} | "
            f"State: {inspection.engine_state} | Detected Context: {inspection.detected_context_tokens} | "
            f"Vision: {vis_cap} ({vis_src})",
            level="info",
        )
        if vis_cap == VISION_UNAVAILABLE:
            self.events.emit(
                EventType.LOG,
                f"[VISION NOTICE] Active model '{self.config.model_name}' reported text-only capability "
                f"({vis_src}). Any visual inspection step will be logged in red as skipped and recorded "
                "as unverified without stopping the project.",
                level="warning",
            )
        return plan

    def run(
        self,
        raw_phases: Optional[List[Dict[str, Any]]] = None,
        resume: bool = False,
        max_turns: int = 5000,
    ) -> Dict[str, Any]:
        self._stop_event.clear()
        self._pause_event.set()
        self._running = True
        self._project_finished = False

        try:
            plan = self._prepare_run(raw_phases, resume=resume)
            self._system_prompt = self.phase_manager.build_system_prompt(self.config.tool_protocol)
            init_session_messages(self, resume=resume)

            active = self.phase_manager.get_active_phase()
            tracked_phase_id = active.id
            tracked_phase_name = active.name
            try:
                self.usage_ledger.begin_phase_telemetry(
                    active.id,
                    active.name,
                    getattr(self, "_initial_metrics_snapshot", None),
                )
            except Exception:
                pass
            self.events.emit(
                EventType.PHASE_CHANGED,
                f"Active Phase {active.id}/{len(plan.phases)}: {active.name}",
                data={"active_phase_id": active.id, "active_phase_name": active.name, "total_phases": len(plan.phases)},
                level="info",
            )
            self.live_request_manager.start_watcher()

            awaiting_compaction = False
            compaction_prev_tokens = 0
            consecutive_json_errors = 0
            consecutive_watchdog_hits = 0
            file_edit_streak: Dict[str, int] = {}
            read_probe_streak = 0
            checks_passed_idle = False
            turns = 0

            while not self._stop_event.is_set() and not self._project_finished and turns < max_turns:
                if not self._wait_if_paused():
                    break

                turns += 1
                self._phase_transitioned_this_turn = False
                if not awaiting_compaction:
                    self._inject_live_requests_if_any(self._messages)

                est_tokens, is_exact = self.context_manager.count_messages_tokens(self._messages, tools_schema=TOOLS_SCHEMA)
                active_tokens = max(est_tokens, self.context_manager.last_engine_tokens)
                snap = self.context_manager.snapshot(active_tokens, is_exact)
                self.events.emit(EventType.CONTEXT_UPDATE, snap.summary_line(), data=snap.to_dict())

                if not awaiting_compaction and self.context_manager.needs_preflight_compaction(active_tokens):
                    self._arm_in_stream_compaction(active_tokens, origin="PRE-FLIGHT")
                    awaiting_compaction = True
                    compaction_prev_tokens = active_tokens

                if awaiting_compaction:
                    self.events.emit(
                        EventType.LOG,
                        "[ORCHESTRATOR] >>> Waiting for model to emit compaction JSON summary (context reset pending)...",
                        level="warning",
                    )

                current_active = self.phase_manager.get_active_phase()
                eff_effort, eff_budget = resolve_reasoning_policy(
                    global_effort=self.config.reasoning_effort,
                    global_budget_tokens=self.config.reasoning_budget_tokens,
                    phase_effort=getattr(current_active, "reasoning_effort", None),
                    phase_budget_tokens=getattr(current_active, "reasoning_budget_tokens", None),
                )
                if self.laya_supervisor.is_enabled():
                    _, laya_effort_res = self.laya_supervisor.supervise_task(
                        phase_id=current_active.id,
                        phase_title=current_active.name,
                        description=str(getattr(current_active, "prompt", "") or current_active.name),
                        context_note=f"phase_mode={getattr(current_active, 'phase_mode', 'implement')}",
                        base_effort=eff_effort,
                        base_budget_tokens=eff_budget,
                        verified_qwen4_runtime=self.adapter._is_verified_strata_qwen4_runtime(),
                        awaiting_compaction=awaiting_compaction,
                    )
                    eff_effort = laya_effort_res.effective_effort
                result = self.adapter.chat_completion(
                    messages=self._messages,
                    max_tokens=self.context_manager.compute_dynamic_max_tokens(active_tokens, for_compaction=awaiting_compaction),
                    tools_schema=TOOLS_SCHEMA,
                    stream=True,
                    stop_event=self._stop_event,
                    allow_thought_watchdog=not awaiting_compaction,
                    reasoning_effort=eff_effort,
                    reasoning_budget_tokens=eff_budget,
                )
                if result.was_stopped:
                    self.events.emit(EventType.STATUS, "Execution stopped cleanly by user.", level="warning")
                    break
                if getattr(result, "vision_stripped_images", 0) > 0:
                    self._turn_attached_images.clear()
                    self.record_unverified_visual_task(
                        {
                            "source": "api_payload",
                            "path": f"({result.vision_stripped_images} attached image(s))",
                            "reason": getattr(result, "vision_fallback_reason", None) or "vision_unavailable",
                            "status": f"unverified_{getattr(result, 'vision_fallback_reason', None) or 'vision_unavailable'}",
                        }
                    )
                elif self._turn_attached_images:
                    raw_msg_ev = result.message or {}
                    final_content = str(raw_msg_ev.get("content") or "").strip()
                    finish_reason = str(getattr(result, "finish_reason", "") or "").strip().lower()
                    has_meaningful_text = len(final_content) >= 5
                    turn_completed_ok = (
                        not getattr(result, "was_stopped", False)
                        and not getattr(result, "watchdog_triggered", False)
                        and finish_reason not in ("error", "interrupted", "cancelled", "stopped", "length")
                    )
                    if turn_completed_ok and has_meaningful_text:
                        try:
                            pid = self.phase_manager.get_active_phase().id
                        except Exception:
                            pid = 0
                        model_ident = self._current_visual_model_identity()
                        for att in self._turn_attached_images:
                            if att.get("sha256"):
                                self.visual_evidence_store.record(
                                    phase_id=pid,
                                    source=str(att.get("source") or "workspace"),
                                    path=str(att.get("path") or ""),
                                    sha256=str(att.get("sha256") or ""),
                                    task=str(att.get("question") or ""),
                                    model_name=model_ident,
                                    summary=final_content,
                                )
                    self._turn_attached_images.clear()

                raw_msg = result.message
                reasoning_str = raw_msg.get("reasoning_content") or ""
                content_str = raw_msg.get("content") or ""
                self.usage_ledger.record_turn(
                    usage=result.usage,
                    timings=result.timings,
                    reasoning_text=reasoning_str,
                    content_text=content_str,
                    retries_used=result.retries_used,
                )

                post_tokens = self.context_manager.extract_post_flight_tokens(result, fallback_estimate=est_tokens)
                post_snap = self.context_manager.snapshot(post_tokens, is_exact=True)
                self.events.emit(
                    EventType.CONTEXT_UPDATE,
                    f"[POST-FLIGHT] {post_snap.summary_line()} | Finish: {result.finish_reason}",
                    data=post_snap.to_dict(),
                )

                if awaiting_compaction:
                    self._messages, _, _ = self.compaction_manager.finalize_compaction(
                        raw_model_output=content_str or reasoning_str,
                        tools=self.tools,
                        system_prompt=self._system_prompt,
                        previous_tokens=max(compaction_prev_tokens, post_tokens),
                    )
                    awaiting_compaction = False
                    compaction_prev_tokens = 0
                    consecutive_json_errors = 0
                    file_edit_streak.clear()
                    read_probe_streak = 0
                    checks_passed_idle = False
                    self.context_manager.reset_tracking()
                    fresh_tok, fresh_exact = self.context_manager.count_messages_tokens(self._messages, tools_schema=TOOLS_SCHEMA)
                    fresh_snap = self.context_manager.snapshot(fresh_tok, fresh_exact)
                    self.events.emit(EventType.CONTEXT_UPDATE, f"[POST-RESET] {fresh_snap.summary_line()}", data=fresh_snap.to_dict())
                    continue

                if result.watchdog_triggered:
                    consecutive_watchdog_hits = handle_watchdog_interruption(
                        self,
                        reasoning_str=reasoning_str,
                        est_tokens=est_tokens,
                        consecutive_watchdog_hits=consecutive_watchdog_hits,
                    )
                    continue
                consecutive_watchdog_hits = 0

                inline_written, inline_errors = self.tools.extract_and_write_inline_files(content_str)
                if inline_written:
                    self.usage_ledger.record_inline_files(len(inline_written))
                    consecutive_json_errors = 0

                native_tool_calls = raw_msg.get("tool_calls") or []
                text_tool_calls = extract_text_tool_calls(content_str) if (not native_tool_calls and self.config.tool_protocol in ("text", "auto")) else []
                is_truncated_empty = (
                    result.finish_reason == "length" and not inline_written and not native_tool_calls and not text_tool_calls
                )
                history_msg, chars_stripped = self._sanitize_assistant_message_with_metrics(
                    raw_msg,
                    strip_reasoning=getattr(self.config, "strip_history_reasoning", True),
                    compact_file_writes=getattr(self.config, "compact_history_file_writes", True),
                    inline_written=inline_written,
                    is_truncated_empty=is_truncated_empty,
                    write_compaction_min_chars=getattr(self.config, "write_compaction_min_chars", 4000),
                )
                if chars_stripped > 0:
                    self.usage_ledger.record_history_compaction_savings(chars_stripped)
                self._messages.append(history_msg)
                self.recovery_manager.save_journal(self._messages)

                wrote_or_tested = len(inline_written) > 0
                if native_tool_calls or text_tool_calls:
                    wrote_or_tested, consecutive_json_errors, read_probe_streak, checks_passed_idle = handle_tool_turn(
                        self,
                        native_tool_calls=native_tool_calls,
                        text_tool_calls=text_tool_calls,
                        inline_written=inline_written,
                        inline_errors=inline_errors,
                        wrote_or_tested=wrote_or_tested,
                        consecutive_json_errors=consecutive_json_errors,
                        file_edit_streak=file_edit_streak,
                        read_probe_streak=read_probe_streak,
                        checks_passed_idle=checks_passed_idle,
                    )
                    if self._project_finished:
                        break
                    if self._phase_transitioned_this_turn:
                        file_edit_streak.clear()
                        read_probe_streak = 0
                        checks_passed_idle = False
                        self._last_passed_checks_fp = None
                        self._audit_seen_probes.clear()
                        self._audit_total_probes = 0
                        self._audit_violations.clear()
                        self._messages = self._build_fresh_phase_messages()
                        continue
                else:
                    read_probe_streak, checks_passed_idle = handle_non_tool_turn(
                        self,
                        inline_written=inline_written,
                        inline_errors=inline_errors,
                        file_edit_streak=file_edit_streak,
                        read_probe_streak=read_probe_streak,
                        checks_passed_idle=checks_passed_idle,
                    )

                effective_post_tokens = compute_effective_post_tokens(
                    self, result=result, est_tokens=est_tokens, post_tokens=post_tokens, chars_stripped=chars_stripped
                )
                if not awaiting_compaction and self.context_manager.should_trigger_compaction(
                    effective_post_tokens, wrote_or_tested=wrote_or_tested
                ):
                    self._arm_in_stream_compaction(effective_post_tokens, origin="POST-FLIGHT")
                    awaiting_compaction = True
                    compaction_prev_tokens = effective_post_tokens

                try:
                    post_active = self.phase_manager.get_active_phase()
                    if self._project_finished or post_active.id != tracked_phase_id:
                        boundary_snap = self.adapter.fetch_strata_metrics()
                        self.usage_ledger.end_phase_telemetry(
                            tracked_phase_id,
                            tracked_phase_name,
                            "completed",
                            boundary_snap,
                        )
                        if not self._project_finished:
                            tracked_phase_id = post_active.id
                            tracked_phase_name = post_active.name
                            self.usage_ledger.begin_phase_telemetry(
                                tracked_phase_id,
                                tracked_phase_name,
                                boundary_snap,
                            )
                except Exception:
                    pass
                self.recovery_manager.save_journal(self._messages)
                if not awaiting_compaction:
                    self._maybe_run_periodic_backup()

            if self._stop_event.is_set() and not self._project_finished:
                try:
                    self.recovery_manager.save_journal(self._messages)
                    active_now = self.phase_manager.get_active_phase()
                    if plan is not None:
                        self.recovery_manager.save_state(
                            {
                                "timestamp": utc_now_iso(),
                                "plan_id": plan.plan_id,
                                "active_phase_id": active_now.id,
                                "active_phase_name": active_now.name,
                                "completed_phase_ids": list(plan.completed_phase_ids),
                                "stopped_by_user": True,
                            }
                        )
                    if self.config.backup.enabled:
                        self.backup_manager.create_snapshot(
                            phase_id=active_now.id,
                            kind="stop_save",
                            skip_if_unchanged=False,
                            note=f"Latest Active [Stop & Save] — Phase {active_now.id} ({active_now.name})",
                        )
                except Exception as err:
                    self.events.emit(
                        EventType.BACKUP_WARNING,
                        f"[BACKUP WARNING] Stop & Save snapshot skipped: {err}",
                        level="warning",
                    )
            if not self._project_finished and turns >= max_turns:
                self.events.emit(
                    EventType.LOG,
                    f"[ORCHESTRATOR] Reached max_turns limit ({max_turns}). Saving state cleanly for resume.",
                    level="warning",
                )

            return finalize_session_reports(self)
        except Exception as err:
            try:
                open_pid = self.usage_ledger.open_phase_telemetry_id
                if open_pid is not None and self.phase_manager.plan is not None:
                    p_obj = self.phase_manager.plan.get_phase(open_pid)
                    self.usage_ledger.end_phase_telemetry(
                        open_pid,
                        p_obj.name if p_obj else f"Phase {open_pid}",
                        "failed",
                        self.adapter.fetch_strata_metrics(),
                    )
            except Exception:
                pass
            self.usage_ledger.record_error(str(err))
            self.events.emit(EventType.ERROR, f"[ORCHESTRATOR ERROR] {err}", level="error")
            raise
        finally:
            try:
                self.laya_supervisor.shutdown()
            except Exception:
                pass
            self.live_request_manager.stop_watcher()
            self._running = False

    def run_smoke_test(self) -> Dict[str, Any]:
        inspection = self.adapter.inspect_server()
        if not inspection.reachable:
            raise RuntimeError(f"Smoke test failed: server unreachable at {self.config.api_base_url}: {inspection.error}")
        if not self.config.model_name and inspection.active_model_ids:
            self.config.model_name = inspection.active_model_ids[0]
        tok_count, is_exact = self.adapter.count_tokens("LAPO smoke test tokenization check.")
        resp = self.adapter.chat_completion(
            messages=[{"role": "system", "content": "Reply with the exact word OK."}, {"role": "user", "content": "Ping"}],
            max_tokens=64,
            tools_schema=None,
            stream=True,
        )
        return {
            "reachable": True,
            "model": self.config.model_name,
            "detected_context_tokens": inspection.detected_context_tokens,
            "tokenize_exact": is_exact,
            "sample_tokens": tok_count,
            "reply_preview": (resp.message.get("content") or resp.message.get("reasoning_content") or "")[:120],
            "elapsed_s": round(resp.elapsed_s, 2),
        }