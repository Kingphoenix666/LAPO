"""
Headless Prompt & Autonomous Task Runner for LAPO MCP / VS Code IDE clients.

Enables direct prompt execution from VS Code (without opening Desktop GUI or Terminal)
while preserving 100% of LAPO Python Core invariants:
- Single active executor per workspace (backed by `ExecutionBridge` ownership).
- Full `ProjectOrchestrator` execution in `"task"` mode (FileLockManager, BackupManager,
  VerificationManager, ActivityJournal, and live SSE streaming).
- Read-only `"ask"` mode via `StrataAdapter.chat_completion` for fast code questions
  without mutating workspace files.
- Immediate `pause`, `resume`, `stop` control directly on the running headless worker.
"""

from __future__ import annotations

import collections
import os
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import RuntimeConfig
from lapo.core.execution_bridge import ExecutionBridge
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.terminal_runner import TerminalApprovalRequest
from lapo.events import EventBus, EventType, OrchestratorEvent
from lapo.mcp.ide_runtime import resolve_workspace_api_key
from lapo.review.journal import ActivityJournal


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class _WorkspaceRunState:
    workspace_alias: str
    run_id: str = ""
    mode: str = "task"  # "task" | "ask"
    status: str = "idle"  # "idle" | "running" | "paused" | "completed" | "failed" | "stopped"
    model_name: str = ""
    api_base_url: str = ""
    prompt_preview: str = ""
    started_at: str = ""
    finished_at: str = ""
    last_answer: str = ""
    error: str = ""
    actor_id: str = ""
    orchestrator: Optional[ProjectOrchestrator] = None
    stop_event: threading.Event = field(default_factory=threading.Event)
    thread: Optional[threading.Thread] = None
    logs: Deque[Dict[str, str]] = field(default_factory=lambda: collections.deque(maxlen=80))

    def append_log(self, level: str, message: str) -> None:
        text = str(message or "").strip()
        if not text:
            return
        self.logs.append(
            {
                "timestamp": _utc_now_iso(),
                "level": str(level or "info"),
                "message": text[:600],
            }
        )

    def to_safe_dict(self) -> Dict[str, Any]:
        is_alive = bool(self.thread is not None and self.thread.is_alive())
        paused = bool(
            self.orchestrator is not None
            and is_alive
            and getattr(self.orchestrator, "is_paused", False)
        )
        effective_status = self.status
        if is_alive and paused:
            effective_status = "paused"
        elif is_alive and effective_status not in ("running", "paused"):
            effective_status = "running"
        return {
            "workspace": self.workspace_alias,
            "run_id": self.run_id,
            "mode": self.mode,
            "status": effective_status,
            "running": is_alive,
            "paused": paused,
            "model_name": self.model_name,
            "api_base_url": self.api_base_url,
            "prompt_preview": self.prompt_preview,
            "actor_id": self.actor_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "last_answer": self.last_answer,
            "error": self.error,
            "recent_logs": list(self.logs)[-40:],
        }


class HeadlessPromptRunner:
    """Process-wide manager for headless IDE-triggered LAPO runs across multiple workspaces."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._runs: Dict[str, _WorkspaceRunState] = {}

    def _key(self, workspace_alias: str) -> str:
        return str(workspace_alias or "default").strip().lower() or "default"

    def get_status(self, workspace_alias: str) -> Dict[str, Any]:
        key = self._key(workspace_alias)
        with self._lock:
            st = self._runs.get(key)
            if st is None:
                return _WorkspaceRunState(workspace_alias=key).to_safe_dict()
            return st.to_safe_dict()

    def control_active_run(self, workspace_alias: str, command: str) -> Optional[Dict[str, Any]]:
        """Apply `pause` / `resume` / `stop` directly to an in-process headless run if active."""
        key = self._key(workspace_alias)
        cmd = str(command or "").strip().lower()
        with self._lock:
            st = self._runs.get(key)
            if st is None or st.thread is None or not st.thread.is_alive():
                return None
            if cmd == "pause":
                if st.orchestrator is not None:
                    st.orchestrator.pause()
                    st.status = "paused"
                    st.append_log("warning", "Headless run paused by operator.")
                    return {"ok": True, "status": "paused", "run_id": st.run_id, "headless": True}
                return {"ok": False, "status": "unsupported_in_ask_mode", "error": "Ask mode cannot be paused."}
            if cmd == "resume":
                if st.orchestrator is not None:
                    st.orchestrator.resume()
                    st.status = "running"
                    st.append_log("info", "Headless run resumed by operator.")
                    return {"ok": True, "status": "running", "run_id": st.run_id, "headless": True}
                return {"ok": False, "status": "unsupported_in_ask_mode", "error": "Ask mode cannot be resumed."}
            if cmd == "stop":
                st.stop_event.set()
                if st.orchestrator is not None:
                    st.orchestrator.stop()
                st.status = "stopped"
                st.append_log("warning", "Stop requested by operator.")
                return {"ok": True, "status": "stopping", "run_id": st.run_id, "headless": True}
        return None

    def start_prompt_run(
        self,
        *,
        cfg: RuntimeConfig,
        workspace_alias: str,
        prompt: str,
        mode: str = "task",
        model_name: Optional[str] = None,
        api_base_url: Optional[str] = None,
        verification_commands: Optional[List[str]] = None,
        resume: bool = False,
        actor_id: str = "admin",
        credential_vault_path: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Launch a headless `"task"` (ProjectOrchestrator) or `"ask"` (read-only chat) run."""
        clean_mode = str(mode or "task").strip().lower()
        if clean_mode not in ("task", "ask"):
            return {"ok": False, "status": "invalid_request", "error": f"Unsupported mode '{mode}'. Use 'task' or 'ask'."}
        clean_prompt = str(prompt or "").strip()
        if not clean_prompt and not resume:
            return {"ok": False, "status": "invalid_request", "error": "prompt must not be empty."}

        key = self._key(workspace_alias)
        with self._lock:
            existing = self._runs.get(key)
            if existing is not None and existing.thread is not None and existing.thread.is_alive():
                return {
                    "ok": False,
                    "status": "already_running",
                    "workspace": workspace_alias,
                    "run": existing.to_safe_dict(),
                    "error": f"A headless LAPO run ({existing.run_id}) is already active on workspace '{workspace_alias}'.",
                }

            # Prepare RuntimeConfig with encrypted Vault API key & optional overrides
            run_cfg = RuntimeConfig.from_dict(cfg.to_safe_dict())
            api_key, _, _ = resolve_workspace_api_key(
                cfg.workspace_dir,
                workspace_alias,
                credential_vault_path=credential_vault_path,
            )
            run_cfg.api_key = api_key
            if api_base_url and str(api_base_url).strip():
                run_cfg.api_base_url = str(api_base_url).strip()
            if model_name and str(model_name).strip():
                run_cfg.model_name = str(model_name).strip()
            run_cfg.__post_init__()
            run_cfg.ensure_orchestrator_dirs()

            run_id = f"ide_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
            bridge = ExecutionBridge(run_cfg.orchestrator_dir)
            if clean_mode == "task":
                acquired, _ = bridge.acquire_executor_ownership(
                    run_id=run_id,
                    owner_pid=os.getpid(),
                    active_phase_id=1,
                )
                if not acquired:
                    return {
                        "ok": False,
                        "status": "executor_already_running",
                        "workspace": workspace_alias,
                        "error": "Another LAPO Executor process currently owns this workspace.",
                    }

            state = _WorkspaceRunState(
                workspace_alias=key,
                run_id=run_id,
                mode=clean_mode,
                status="running",
                model_name=run_cfg.model_name or "(auto)",
                api_base_url=run_cfg.api_base_url,
                prompt_preview=clean_prompt[:180] if clean_prompt else "(resume active plan)",
                started_at=_utc_now_iso(),
                actor_id=str(actor_id or "admin"),
            )
            state.append_log("info", f"Starting {clean_mode} run {run_id} (model={state.model_name})")
            self._runs[key] = state

            if clean_mode == "ask":
                t = threading.Thread(
                    target=self._run_ask_worker,
                    args=(state, run_cfg, clean_prompt),
                    name=f"lapo-ide-ask-{key}",
                    daemon=True,
                )
            else:
                t = threading.Thread(
                    target=self._run_task_worker,
                    args=(state, run_cfg, bridge, clean_prompt, list(verification_commands or []), bool(resume)),
                    name=f"lapo-ide-task-{key}",
                    daemon=True,
                )
            state.thread = t
            t.start()

            return {
                "ok": True,
                "status": "started",
                "workspace": workspace_alias,
                "run": state.to_safe_dict(),
            }

    def _run_ask_worker(self, state: _WorkspaceRunState, cfg: RuntimeConfig, prompt: str) -> None:
        journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
        journal.append_event(
            "prompt.ask.started",
            f"IDE Ask started by '{state.actor_id}': {prompt[:120]}",
            actor_id=state.actor_id,
            actor_role="admin",
            visibility_class="observer_safe",
            metadata={"run_id": state.run_id, "mode": "ask", "model_name": cfg.model_name},
        )
        try:
            events = EventBus()
            adapter = StrataAdapter(cfg, event_bus=events)
            if not cfg.model_name:
                models, err = adapter.discover_models()
                if models:
                    cfg.model_name = models[0].id
                    state.model_name = cfg.model_name
                else:
                    raise RuntimeError(f"No model selected and model discovery failed: {err or 'no models found'}")

            # Build compact workspace snapshot (top-level entries only, zero sensitive files)
            entries: List[str] = []
            try:
                for p in sorted(cfg.workspace_dir.iterdir(), key=lambda x: x.name.lower())[:40]:
                    name = p.name + ("/" if p.is_dir() else "")
                    if name.startswith(".") or name in ("node_modules/", "__pycache__/"):
                        continue
                    entries.append(name)
            except OSError:
                pass

            sys_prompt = (
                "You are LAPO Assistant running inside the user's IDE in read-only Ask mode. "
                f"Active workspace: '{cfg.workspace_dir.name}'. "
                f"Top-level files: {', '.join(entries) if entries else '(empty)'}. "
                "Answer clearly and concisely."
            )
            messages = [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": prompt},
            ]
            res = adapter.chat_completion(
                messages,
                tools_schema=None,
                stream=True,
                stop_event=state.stop_event,
            )
            if res.was_stopped:
                state.status = "stopped"
                state.append_log("warning", "Ask run stopped by operator.")
            else:
                answer = str((res.message or {}).get("content") or "").strip()
                state.last_answer = answer
                state.status = "completed"
                state.append_log("success", f"Model replied ({len(answer)} chars).")
                journal.append_event(
                    "prompt.ask.completed",
                    f"Model '{cfg.model_name}' answered IDE Ask ({len(answer)} chars).",
                    actor_id=state.actor_id,
                    actor_role="admin",
                    visibility_class="observer_safe",
                    metadata={"run_id": state.run_id, "mode": "ask", "model_name": cfg.model_name},
                )
        except Exception as err:
            state.status = "failed"
            state.error = str(err)[:500]
            state.append_log("error", state.error)
            journal.append_event(
                "prompt.ask.failed",
                f"IDE Ask failed: {state.error[:160]}",
                actor_id=state.actor_id,
                actor_role="admin",
                visibility_class="observer_safe",
                metadata={"run_id": state.run_id, "mode": "ask"},
            )
        finally:
            state.finished_at = _utc_now_iso()

    def _run_task_worker(
        self,
        state: _WorkspaceRunState,
        cfg: RuntimeConfig,
        bridge: ExecutionBridge,
        prompt: str,
        verification_commands: List[str],
        resume: bool,
    ) -> None:
        bus = EventBus()

        def _on_event(ev: OrchestratorEvent) -> None:
            if ev.type in (
                EventType.STATUS,
                EventType.PHASE_CHANGED,
                EventType.TOOL_CALL,
                EventType.FILE_COMMITTED,
                EventType.VERIFICATION_RESULT,
                EventType.ERROR,
                EventType.SESSION_COMPLETED,
            ):
                state.append_log(ev.level, ev.message)
            elif ev.type == EventType.CONTENT_DELTA and ev.message:
                if len(state.last_answer) < 16000:
                    state.last_answer += ev.message

        bus.subscribe(_on_event)

        def _headless_terminal_approval(req: TerminalApprovalRequest) -> str:
            # Fail-closed for high-risk shell commands in headless mode unless profile explicitly allows
            if getattr(req, "risk_level", "high") == "low":
                return "allow_once"
            return "deny"

        try:
            orch = ProjectOrchestrator(
                cfg,
                event_bus=bus,
                approval_callback=lambda _phase, _suite: (True, "Auto-approved in headless IDE task"),
                final_review_callback=lambda _summary, _path: (True, False),
                terminal_approval_callback=_headless_terminal_approval,
            )
            state.orchestrator = orch
            state.model_name = cfg.model_name or "(auto)"

            raw_phases = None
            if not resume:
                raw_phases = [
                    {
                        "id": 1,
                        "name": "IDE Prompt Task",
                        "prompt": prompt,
                        "verification_commands": verification_commands,
                    }
                ]

            report = orch.run(raw_phases=raw_phases, resume=resume)
            state.model_name = orch.config.model_name or state.model_name
            if state.stop_event.is_set() or report.get("status") == "stopped":
                state.status = "stopped"
            elif report.get("completed") or report.get("status") in ("completed", "success"):
                state.status = "completed"
            else:
                state.status = str(report.get("status") or "completed")
            if not state.last_answer:
                state.last_answer = str(report.get("summary") or f"Task finished with status: {state.status}")
            state.append_log("success", f"Headless task finished ({state.status}).")
        except Exception as err:
            state.status = "failed"
            state.error = str(err)[:500]
            state.append_log("error", state.error)
        finally:
            state.finished_at = _utc_now_iso()
            state.orchestrator = None
            try:
                bridge.release_executor_ownership(owner_pid=os.getpid(), final_state=state.status)
            except Exception:
                pass


_GLOBAL_PROMPT_RUNNER = HeadlessPromptRunner()


def get_headless_prompt_runner() -> HeadlessPromptRunner:
    return _GLOBAL_PROMPT_RUNNER
