"""Atomic session state & journal persistence with strict plan-identity crash recovery."""

from __future__ import annotations

from lapo.core.multimodal import content_to_plain_text

import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from lapo.adapters.provider_compat import redact_credentials_for_journal
from lapo.config import RuntimeConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.models import PhasePlan, atomic_write_json, read_json_safe


RESTORE_JOURNAL_FILENAME = "restore_journal.json"


@dataclass
class RecoveryInspection:
    has_existing_session: bool
    can_resume: bool
    plan_id: Optional[str] = None
    active_phase_id: Optional[int] = None
    active_phase_name: str = ""
    completed_phases: int = 0
    total_phases: int = 0
    journal_message_count: int = 0
    lock_integrity_issues: List[Dict[str, str]] = field(default_factory=list)
    incomplete_restore: Optional[Dict[str, Any]] = None
    reason: str = ""


class RecoveryManager:
    """
    Manages atomic persistence of `state.json` and `journal.json`, verifies plan identity
    and incomplete restore journals before resuming, and safely archives old orchestrator
    state directories on fresh start without polluting the workspace.
    """

    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config

    def save_state(self, state_data: Dict[str, Any]) -> None:
        atomic_write_json(self.config.state_file, state_data)

    def load_state(self) -> Optional[Dict[str, Any]]:
        data = read_json_safe(self.config.state_file)
        return data if isinstance(data, dict) else None

    def save_journal(self, messages: List[Dict[str, Any]]) -> None:
        sanitized = redact_credentials_for_journal(messages, api_key=self.config.api_key)
        atomic_write_json(self.config.journal_file, sanitized)

    def load_journal(self) -> Optional[List[Dict[str, Any]]]:
        data = read_json_safe(self.config.journal_file)
        if not isinstance(data, list) or len(data) < 2:
            return None

        # Trim trailing empty assistant stubs left behind by an abrupt crash
        cleaned = list(data)
        while (
            len(cleaned) > 2
            and isinstance(cleaned[-1], dict)
            and cleaned[-1].get("role") == "assistant"
            and not cleaned[-1].get("tool_calls")
            and not content_to_plain_text(cleaned[-1].get("content")).strip()
        ):
            cleaned.pop()

        # Reconcile unresolved trailing assistant tool_calls interrupted before tool_result
        cleaned = self._reconcile_unresolved_tool_calls(cleaned)
        return cleaned if len(cleaned) >= 2 else None

    @staticmethod
    def _reconcile_unresolved_tool_calls(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        If an abrupt interruption saved an assistant message with `tool_calls` before all
        corresponding `role: "tool"` results were persisted, append explicit non-completed
        tool results so resume never silently treats pending calls as completed or breaks
        tool-call message ordering.
        """
        if not messages:
            return messages
        idx = len(messages) - 1
        seen_tool_ids: set[str] = set()
        while idx >= 0 and isinstance(messages[idx], dict) and messages[idx].get("role") == "tool":
            tid = str(messages[idx].get("tool_call_id") or "").strip()
            if tid:
                seen_tool_ids.add(tid)
            idx -= 1
        if idx < 0 or not isinstance(messages[idx], dict):
            return messages
        tail_assistant = messages[idx]
        if tail_assistant.get("role") != "assistant":
            return messages
        tool_calls = tail_assistant.get("tool_calls")
        if not isinstance(tool_calls, list) or not tool_calls:
            return messages
        import json as _json

        out = list(messages)
        for pos, tc in enumerate(tool_calls):
            if not isinstance(tc, dict):
                continue
            tc_id = str(tc.get("id") or f"interrupted_call_{pos}").strip()
            if tc_id in seen_tool_ids:
                continue
            fn_name = str(((tc.get("function") or {}).get("name")) or "unknown_tool")
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "name": fn_name,
                    "content": _json.dumps(
                        {
                            "status": "interrupted_before_result",
                            "completed": False,
                            "error": (
                                f"LAPO session was interrupted before `{fn_name}` finished. "
                                "Do NOT assume this tool call succeeded; inspect workspace state before retrying."
                            ),
                        },
                        ensure_ascii=False,
                    ),
                }
            )
        return out

    def inspect_incomplete_restore(self) -> Optional[Dict[str, Any]]:
        journal_path = self.config.orchestrator_dir / RESTORE_JOURNAL_FILENAME
        data = read_json_safe(journal_path)
        if isinstance(data, dict) and data.get("status") != "completed":
            return data
        return None

    def inspect_workspace(
        self,
        expected_plan_id: Optional[str] = None,
    ) -> RecoveryInspection:
        incomplete_restore = self.inspect_incomplete_restore()
        if incomplete_restore is not None:
            return RecoveryInspection(
                has_existing_session=True,
                can_resume=False,
                incomplete_restore=incomplete_restore,
                reason=(
                    "Incomplete rollback detected! A previous Restore operation crashed before completing "
                    f"(target='{incomplete_restore.get('snapshot_id')}', "
                    f"pre_rollback='{incomplete_restore.get('pre_rollback_id')}'). "
                    "Complete the restore or recover to pre_rollback before resuming execution."
                ),
            )

        plan_data = read_json_safe(self.config.plan_file)
        if not isinstance(plan_data, dict) or not plan_data.get("phases"):
            return RecoveryInspection(
                has_existing_session=False,
                can_resume=False,
                reason="No existing phase execution plan found in workspace.",
            )

        plan = PhasePlan.from_manifest_dict(plan_data)
        journal = self.load_journal()
        lock_mgr = FileLockManager(self.config)
        integrity_issues = lock_mgr.verify_integrity()

        if expected_plan_id and plan.plan_id != expected_plan_id:
            return RecoveryInspection(
                has_existing_session=True,
                can_resume=False,
                plan_id=plan.plan_id,
                active_phase_id=plan.active_phase_id,
                active_phase_name=plan.active_phase.name if plan.active_phase else "",
                completed_phases=len(plan.completed_phase_ids),
                total_phases=len(plan.phases),
                journal_message_count=len(journal) if journal else 0,
                lock_integrity_issues=integrity_issues,
                reason=(
                    f"Plan identity mismatch: saved plan '{plan.plan_id}' differs from "
                    f"supplied plan '{expected_plan_id}'. Refusing to resume an unrelated plan."
                ),
            )

        if plan.is_finished:
            return RecoveryInspection(
                has_existing_session=True,
                can_resume=False,
                plan_id=plan.plan_id,
                active_phase_id=plan.active_phase_id,
                active_phase_name=plan.active_phase.name if plan.active_phase else "",
                completed_phases=len(plan.completed_phase_ids),
                total_phases=len(plan.phases),
                journal_message_count=len(journal) if journal else 0,
                lock_integrity_issues=integrity_issues,
                reason="Saved session already completed all phases.",
            )

        return RecoveryInspection(
            has_existing_session=True,
            can_resume=True,
            plan_id=plan.plan_id,
            active_phase_id=plan.active_phase_id,
            active_phase_name=plan.active_phase.name if plan.active_phase else "",
            completed_phases=len(plan.completed_phase_ids),
            total_phases=len(plan.phases),
            journal_message_count=len(journal) if journal else 0,
            lock_integrity_issues=integrity_issues,
            reason="Resumable session detected.",
        )

    def archive_previous_session(self) -> Optional[Path]:
        """Archive an old orchestrator state directory cleanly without polluting the workspace."""
        orch_dir = self.config.orchestrator_dir
        if not orch_dir.is_dir():
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive_parent = orch_dir.parent
        base_name = f"{orch_dir.name}_archive_{stamp}"
        archive_path = archive_parent / base_name
        counter = 1
        while archive_path.exists():
            archive_path = archive_parent / f"{base_name}_{counter}"
            counter += 1
        shutil.move(str(orch_dir), str(archive_path))
        return archive_path