"""
Multi-profile Terminal Execution Engine for LAPO v1.3.0.
Delegates risk/redaction helpers to `terminal_security.py` and process-tree/shell
handling to `process_tree.py`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import RuntimeConfig
from lapo.core.process_tree import (
    _ELEVATION_BLOCKED_EXES,
    JobObjectContainmentError,
    Win32JobProcess,
    _WindowsJobObject,
    kill_process_tree,
    resolve_shell_argv,
    resolve_shell_candidates,
    spawn_win32_suspended_in_job,
)
from lapo.core.terminal_security import (
    TerminalApprovalCallback,
    TerminalApprovalRequest,
    TerminalPolicyDecision,
    TerminalPolicyTier,
    analyze_command_risk,
    classify_terminal_policy,
    is_process_escape_command,
    is_protected_orchestrator_access,
    is_protected_orchestrator_mutation,
    redact_secrets,
    strip_ansi_codes,
)
from lapo.events import EventBus, EventType
from lapo.models import VerificationCommandResult, utc_now_iso

AUTO_APPROVE_LOW_RISK_NOTE_TOKEN = "[AUTO_APPROVE_LOW_RISK_PHASE]"
__all__ = [
    "AUTO_APPROVE_LOW_RISK_NOTE_TOKEN",
    "TerminalApprovalCallback",
    "TerminalApprovalRequest",
    "TerminalRunner",
    "_WindowsJobObject",
    "analyze_command_risk",
    "kill_process_tree",
    "redact_secrets",
    "resolve_shell_argv",
    "resolve_shell_candidates",
    "strip_ansi_codes",
]


class TerminalRunner:
    """
    Executes terminal commands according to `config.terminal.profile`, enforces user
    approvals, kills runaway process trees reliably, redacts secrets, and writes
    an append-only JSONL audit log to `.orchestrator/logs/terminal_audit.jsonl`.
    """

    AUDIT_FILENAME = "terminal_audit.jsonl"

    def __init__(
        self,
        config: RuntimeConfig,
        event_bus: Optional[EventBus] = None,
        laya_supervisor: Optional[Any] = None,
) -> None:
        self.config = config
        self.workspace_root = config.workspace_dir.resolve()
        self.events = event_bus or EventBus()
        self._audit_lock = threading.Lock()
        self._approval_state_lock = threading.Lock()
        self._auto_approve_low_risk_phases: set[int] = set()
        self.laya_supervisor = laya_supervisor
    def enable_low_risk_auto_approve_for_phase(self, phase_id: int) -> None:
        with self._approval_state_lock:
            self._auto_approve_low_risk_phases.add(int(phase_id))
    def clear_low_risk_auto_approve(self, phase_id: Optional[int] = None) -> None:
        with self._approval_state_lock:
            if phase_id is None:
                self._auto_approve_low_risk_phases.clear()
            else:
                self._auto_approve_low_risk_phases.discard(int(phase_id))
    def is_low_risk_auto_approved(self, phase_id: int) -> bool:
        with self._approval_state_lock:
            return int(phase_id) in self._auto_approve_low_risk_phases

    @property
    def audit_log_path(self) -> Path:
        return self.config.logs_dir / self.AUDIT_FILENAME

    def _extra_secrets(self) -> List[str]:
        secrets: List[str] = []
        if self.config.api_key:
            secrets.append(self.config.api_key)
        for env_k, env_v in os.environ.items():
            upper = env_k.upper()
            if any(tok in upper for tok in ("API_KEY", "SECRET", "TOKEN", "PASSWORD")) and len(env_v) >= 8:
                secrets.append(env_v)
        return secrets

    def sanitize_text(self, text: str) -> str:
        cleaned = strip_ansi_codes(text)
        if self.config.terminal.redact_secrets:
            return redact_secrets(cleaned, extra_secrets=self._extra_secrets())
        return cleaned

    def append_audit_record(self, record: Dict[str, Any]) -> None:
        """Append one structured JSONL audit event atomically under lock."""
        try:
            self.config.logs_dir.mkdir(parents=True, exist_ok=True)
            payload = dict(record)
            payload.setdefault("timestamp", utc_now_iso())
            if self.config.terminal.redact_secrets and isinstance(payload.get("command"), str):
                payload["command"] = self.sanitize_text(payload["command"])
            line = json.dumps(payload, ensure_ascii=False) + "\n"
            with self._audit_lock:
                with self.audit_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
        except Exception:
            pass

    def read_audit_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not self.audit_log_path.is_file():
            return []
        rows: List[Dict[str, Any]] = []
        try:
            for line in self.audit_log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        rows.append(obj)
                except json.JSONDecodeError:
                    continue
        except Exception:
            return []
        return rows[-limit:] if limit > 0 else rows

    def _spawn_shell_with_fallback(
        self,
        candidates: List[Tuple[List[str], str]],
        popen_kwargs: Dict[str, Any],
        win_job: Optional[_WindowsJobObject] = None,
    ) -> Tuple[Any, str]:
        last_err: Optional[OSError] = None
        for idx, (argv, shell_name) in enumerate(candidates):
            try:
                if sys.platform == "win32":
                    if win_job is None or not win_job.is_available:
                        detail = (
                            win_job.last_error_message
                            if win_job is not None and win_job.last_error_message
                            else "Win32 Job Object unavailable"
                        )
                        raise JobObjectContainmentError(
                            f"Refusing uncontained Windows shell launch: {detail}"
                        )
                    proc = spawn_win32_suspended_in_job(
                        argv,
                        cwd=popen_kwargs.get("cwd"),
                        env=popen_kwargs.get("env"),
                        win_job=win_job,
                    )
                    return proc, shell_name
                proc = subprocess.Popen(argv, **popen_kwargs)
                return proc, shell_name
            except OSError as err:
                winerr = getattr(err, "winerror", None)
                if winerr == 740 and idx + 1 < len(candidates):
                    try:
                        _ELEVATION_BLOCKED_EXES.add(str(Path(argv[0]).resolve()).lower())
                    except Exception:
                        pass
                    next_shell = candidates[idx + 1][1]
                    self.events.emit(
                        EventType.LOG,
                        f"[TERMINAL] Shell '{shell_name}' requires elevation (WinError 740); "
                        f"falling back to '{next_shell}'.",
                        level="warning",
                    )
                    last_err = err
                    continue
                raise
        assert last_err is not None
        raise last_err

    def _enforce_approval_gate(
        self,
        *,
        cmd_clean: str,
        resolved_shell: str,
        profile: str,
        phase_id: int,
        effective_timeout: int,
        risk_level: str,
        risk_reasons: List[str],
        approval_callback: Optional[TerminalApprovalCallback],
        force_approval: bool = False,
        policy_tier: TerminalPolicyTier = TerminalPolicyTier.ALLOW_WITHIN_CAPABILITY,
    ) -> Tuple[str, str]:
        if profile != "approved_full_access":
            if policy_tier == TerminalPolicyTier.MANDATORY_APPROVAL:
                # Mandatory approval commands (deterministic HIGH risk or Laya semantic risk)
                # cannot bypass operator approval even under `trusted_full_access`.
                pass
            elif policy_tier == TerminalPolicyTier.UNCERTAIN_ROUTE_REVIEW:
                return (
                    "auto_trusted_uncertain_review",
                    "Trusted Full Access profile (audited Laya uncertain-route pass-through)",
                )
            else:
                return "auto_trusted", "Trusted Full Access profile"
        if (
            profile == "approved_full_access"
            and policy_tier == TerminalPolicyTier.ALLOW_WITHIN_CAPABILITY
            and not force_approval
            and risk_level == "LOW"
            and self.is_low_risk_auto_approved(phase_id)
        ):
            return (
                "auto_approved_low_risk",
                f"Auto-approved LOW-risk command for Phase {phase_id}",
            )

        req = TerminalApprovalRequest(
            command=cmd_clean,
            shell=resolved_shell,
            cwd=str(self.workspace_root),
            profile=profile,
            phase_id=phase_id,
            timeout_s=effective_timeout,
            risk_level=risk_level,
            risk_reasons=risk_reasons,
        )
        self.events.emit(
            EventType.TERMINAL_APPROVAL_REQUIRED,
            f"[TERMINAL APPROVAL REQUIRED] ({resolved_shell}, risk={risk_level}, tier={policy_tier.value}): "
            f"{self.sanitize_text(cmd_clean)[:140]}",
            data=req.to_dict(),
            level="warning",
        )
        if approval_callback is None:
            if profile == "trusted_full_access" and policy_tier == TerminalPolicyTier.MANDATORY_APPROVAL:
                msg = (
                    "TERMINAL_APPROVAL_UNAVAILABLE: Command classified as MANDATORY_APPROVAL "
                    f"(risk={risk_level}) requires explicit operator approval even under "
                    "'trusted_full_access', but no approval handler is attached."
                )
            else:
                msg = (
                    "TERMINAL_APPROVAL_UNAVAILABLE: Profile 'approved_full_access' requires interactive "
                    "user approval for every command, but no approval handler is attached (e.g. non-interactive mode)."
                )
            self.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": profile,
                    "shell": resolved_shell,
                    "cwd": str(self.workspace_root),
                    "command": cmd_clean,
                    "risk_level": risk_level,
                    "risk_reasons": risk_reasons,
                    "policy_tier": policy_tier.value,
                    "approval_decision": "blocked_no_approver",
                    "approval_note": msg,
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                }
            )
            raise PermissionError(msg)

        approved, note = approval_callback(req)
        raw_note = note or ""
        enable_low_auto = (
            approved
            and profile == "approved_full_access"
            and (AUTO_APPROVE_LOW_RISK_NOTE_TOKEN in raw_note)
        )
        clean_note = raw_note.replace(AUTO_APPROVE_LOW_RISK_NOTE_TOKEN, "").strip()
        approval_note = clean_note or ("Approved by user" if approved else "Denied by user")
        if enable_low_auto:
            self.enable_low_risk_auto_approve_for_phase(phase_id)
            approval_note = f"{approval_note} (LOW-risk auto-approve enabled for Phase {phase_id})"
            self.events.emit(
                EventType.LOG,
                f"[TERMINAL] Auto-approve enabled for LOW-risk commands in Phase {phase_id} "
                "(MEDIUM/HIGH commands still require explicit approval).",
                level="info",
            )
        if not approved:
            self.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": profile,
                    "shell": resolved_shell,
                    "cwd": str(self.workspace_root),
                    "command": cmd_clean,
                    "risk_level": risk_level,
                    "risk_reasons": risk_reasons,
                    "policy_tier": policy_tier.value,
                    "approval_decision": "denied",
                    "approval_note": approval_note,
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                }
            )
            self.events.emit(
                EventType.TERMINAL_EXECUTED,
                f"[TERMINAL DENIED] {self.sanitize_text(cmd_clean)[:120]} ({approval_note})",
                level="warning",
            )
            raise PermissionError(f"TERMINAL_COMMAND_DENIED_BY_USER: {approval_note}")

        return "approved", approval_note

    def run_full_access_command(
        self,
        command: str,
        *,
        env: Dict[str, str],
        phase_id: int = 1,
        timeout_s: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
        approval_callback: Optional[TerminalApprovalCallback] = None,
        phase_title: str = "",
        objective: str = "",
    ) -> VerificationCommandResult:
        """
        Executes a command under `approved_full_access` or `trusted_full_access`.
        Handles approval gate, WinError 740 shell fallback, process-tree isolation,
        timeout/stop termination, secret redaction, full-output logs, and JSONL audit.
        """
        cmd_clean = (command or "").strip()
        if not cmd_clean:
            raise PermissionError("Empty terminal command rejected.")
        if "\x00" in cmd_clean:
            raise PermissionError("NUL byte is forbidden in terminal commands.")

        term_cfg = self.config.terminal
        profile = term_cfg.profile
        if profile not in ("approved_full_access", "trusted_full_access"):
            raise PermissionError(f"Full Access shell execution is disabled under terminal profile '{profile}'.")

        blocked_internal, block_reason = is_protected_orchestrator_access(
            cmd_clean,
            workspace_root=self.workspace_root,
            state_dir=self.config.orchestrator_dir,
        )
        if blocked_internal:
            self.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": profile,
                    "shell": term_cfg.shell,
                    "cwd": str(self.workspace_root),
                    "command": cmd_clean,
                    "risk_level": "HIGH",
                    "risk_reasons": [f"[HIGH] {block_reason}"],
                    "policy_tier": TerminalPolicyTier.HARD_DENY.value,
                    "approval_decision": "blocked_internal_state_guard",
                    "approval_note": block_reason,
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                }
            )
            self.events.emit(
                EventType.TERMINAL_EXECUTED,
                f"[TERMINAL BLOCKED / INTERNAL GUARD] {self.sanitize_text(cmd_clean)[:120]} ({block_reason})",
                level="error",
            )
            raise PermissionError(f"TERMINAL_INTERNAL_STATE_GUARD: {block_reason}")

        blocked_escape, escape_reason = is_process_escape_command(cmd_clean)
        if blocked_escape:
            self.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": profile,
                    "shell": term_cfg.shell,
                    "cwd": str(self.workspace_root),
                    "command": cmd_clean,
                    "risk_level": "HIGH",
                    "risk_reasons": [f"[HIGH] {escape_reason}"],
                    "policy_tier": TerminalPolicyTier.HARD_DENY.value,
                    "approval_decision": "blocked_process_escape_guard",
                    "approval_note": escape_reason,
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                }
            )
            self.events.emit(
                EventType.TERMINAL_EXECUTED,
                f"[TERMINAL BLOCKED / PROCESS ESCAPE GUARD] {self.sanitize_text(cmd_clean)[:120]} ({escape_reason})",
                level="error",
            )
            raise PermissionError(f"TERMINAL_PROCESS_ESCAPE_GUARD: {escape_reason}")

        effective_timeout = int(timeout_s if timeout_s is not None else term_cfg.command_timeout_s)
        risk_level, risk_reasons = analyze_command_risk(cmd_clean)
        candidates = resolve_shell_candidates(term_cfg.shell, cmd_clean)
        resolved_shell = candidates[0][1]

        laya_pre_meta: Optional[Dict[str, Any]] = None
        force_approval = False
        laya_hard_block = False
        laya_block_reason = ""
        laya_mandatory_approval = False
        laya_uncertain_route = False
        laya_policy_note = ""
        if self.laya_supervisor is not None and self.laya_supervisor.is_enabled():
            laya_pre_dec, laya_pre_pol = self.laya_supervisor.supervise_powershell_pre(
                command=cmd_clean,
                cwd=str(self.workspace_root),
                phase_id=phase_id,
                phase_title=phase_title,
                objective=objective,
                deterministic_risk=risk_level,
                deterministic_reasons=risk_reasons,
            )
            risk_level = laya_pre_pol.risk_level
            risk_reasons = laya_pre_pol.risk_reasons
            force_approval = laya_pre_pol.force_approval
            laya_hard_block = laya_pre_pol.hard_block
            laya_block_reason = laya_pre_pol.block_reason
            laya_mandatory_approval = bool(getattr(laya_pre_pol, "mandatory_approval", False))
            laya_uncertain_route = bool(getattr(laya_pre_pol, "uncertain_route_review", False))
            laya_policy_note = laya_pre_pol.policy_note
            laya_pre_meta = {
                "mode": self.laya_supervisor.mode,
                "ok": laya_pre_dec.ok,
                "risk_category": laya_pre_dec.risk_category,
                "decision": laya_pre_dec.decision,
                "route": laya_pre_dec.route,
                "abstain": laya_pre_dec.abstain,
                "unbound": laya_pre_dec.unbound,
                "latency_ms": laya_pre_dec.latency_ms,
                "applied": laya_pre_pol.applied,
                "hard_block": laya_pre_pol.hard_block,
                "force_approval": laya_pre_pol.force_approval,
                "mandatory_approval": laya_mandatory_approval,
                "uncertain_route_review": laya_uncertain_route,
                "policy_tier": getattr(laya_pre_pol, "policy_tier", "allow_within_capability"),
                "policy_note": laya_pre_pol.policy_note,
                "error_kind": laya_pre_dec.error_kind,
            }

        policy_decision = classify_terminal_policy(
            command=cmd_clean,
            deterministic_risk=risk_level,
            deterministic_reasons=risk_reasons,
            workspace_root=self.workspace_root,
            state_dir=self.config.orchestrator_dir,
            laya_hard_block=laya_hard_block,
            laya_block_reason=laya_block_reason,
            laya_mandatory_approval=laya_mandatory_approval,
            laya_uncertain_route=laya_uncertain_route,
            laya_policy_note=laya_policy_note,
        )
        if policy_decision.tier == TerminalPolicyTier.HARD_DENY:
            self.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": profile,
                    "shell": resolved_shell,
                    "cwd": str(self.workspace_root),
                    "command": cmd_clean,
                    "risk_level": policy_decision.risk_level,
                    "risk_reasons": policy_decision.risk_reasons,
                    "policy_tier": policy_decision.tier.value,
                    "approval_decision": "blocked_by_laya" if laya_hard_block else "blocked_policy_hard_deny",
                    "approval_note": policy_decision.reason,
                    "laya_pre": laya_pre_meta,
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                }
            )
            self.events.emit(
                EventType.TERMINAL_EXECUTED,
                f"[TERMINAL BLOCKED BY LAYA] {self.sanitize_text(cmd_clean)[:120]} ({policy_decision.reason})",
                level="warning",
            )
            raise PermissionError(f"{policy_decision.code}: {policy_decision.reason}")

        approval_decision, approval_note = self._enforce_approval_gate(
            cmd_clean=cmd_clean,
            resolved_shell=resolved_shell,
            profile=profile,
            phase_id=phase_id,
            effective_timeout=effective_timeout,
            risk_level=risk_level,
            risk_reasons=risk_reasons,
            approval_callback=approval_callback,
            force_approval=force_approval,
            policy_tier=policy_decision.tier,
        )

        start_mono = time.monotonic()
        popen_kwargs: Dict[str, Any] = {
            "cwd": self.workspace_root,
            "env": env,
            "shell": False,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        win_job: Optional[_WindowsJobObject] = None
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            win_job = _WindowsJobObject()
        else:
            popen_kwargs["start_new_session"] = True

        try:
            proc, resolved_shell = self._spawn_shell_with_fallback(
                candidates,
                popen_kwargs,
                win_job=win_job,
            )
        except JobObjectContainmentError as err:
            if win_job is not None:
                win_job.close()
            self.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": profile,
                    "shell": resolved_shell,
                    "cwd": str(self.workspace_root),
                    "command": cmd_clean,
                    "risk_level": risk_level,
                    "risk_reasons": risk_reasons,
                    "policy_tier": policy_decision.tier.value,
                    "approval_decision": "blocked_job_object_containment",
                    "approval_note": str(err),
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                    "job_object_assigned": False,
                }
            )
            self.events.emit(
                EventType.TERMINAL_EXECUTED,
                f"[TERMINAL BLOCKED / JOB CONTAINMENT] {self.sanitize_text(cmd_clean)[:120]} ({err})",
                level="error",
            )
            raise PermissionError(f"TERMINAL_JOB_OBJECT_CONTAINMENT_FAILED: {err}") from err
        except Exception:
            if win_job is not None:
                win_job.close()
            raise

        # On Windows, `spawn_win32_suspended_in_job` already verified `IsProcessInJob`
        # before calling `ResumeThread`, so a successful spawn guarantees containment.
        job_assigned = bool(sys.platform == "win32" and win_job is not None and win_job.is_available)
        stdout_chunks: List[str] = []
        stderr_chunks: List[str] = []

        def _drain_stream(stream: Any, bucket: List[str]) -> None:
            if stream is None:
                return
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    bucket.append(chunk)
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, stdout_chunks), daemon=True)
        t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, stderr_chunks), daemon=True)
        t_out.start()
        t_err.start()

        timed_out = False
        stopped_by_user = False
        tree_killed = False

        try:
            deadline = start_mono + effective_timeout
            while proc.poll() is None:
                if stop_event is not None and stop_event.is_set():
                    stopped_by_user = True
                    tree_killed = kill_process_tree(proc, win_job=win_job)
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    tree_killed = kill_process_tree(proc, win_job=win_job)
                    break
                time.sleep(0.05)

            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
        finally:
            if hasattr(proc, "close_handles"):
                proc.close_handles()
            if win_job is not None:
                win_job.close()

        dur = round(time.monotonic() - start_mono, 3)
        full_stdout = self.sanitize_text("".join(stdout_chunks))
        full_stderr = self.sanitize_text("".join(stderr_chunks))

        if timed_out:
            full_stderr = (
                f"{full_stderr}\n[LAPO TERMINAL TIMEOUT] Command exceeded {effective_timeout}s and the entire "
                "process tree (shell + children) was terminated."
            ).strip()
            exit_code = -1
        elif stopped_by_user:
            full_stderr = (
                f"{full_stderr}\n[LAPO TERMINAL STOPPED] Execution was canceled by user and the process tree was terminated."
            ).strip()
            exit_code = -1
        else:
            exit_code = int(proc.returncode if proc.returncode is not None else -1)

        stdout_truncated = len(full_stdout) > 4000
        stderr_truncated = len(full_stderr) > 4000
        res = VerificationCommandResult(
            command=self.sanitize_text(cmd_clean),
            exit_code=exit_code,
            passed=(exit_code == 0 and not timed_out and not stopped_by_user),
            stdout=full_stdout[-4000:],
            stderr=full_stderr[-4000:],
            duration_s=dur,
        )

        full_log_rel: Optional[str] = None
        if stdout_truncated or stderr_truncated:
            try:
                self.config.logs_dir.mkdir(parents=True, exist_ok=True)
                log_name = f"terminal_{int(time.time() * 1000)}_{os.getpid()}.log"
                (self.config.logs_dir / log_name).write_text(
                    f"COMMAND: {self.sanitize_text(cmd_clean)}\n"
                    f"PROFILE: {profile} | SHELL: {resolved_shell}\n"
                    f"EXIT_CODE: {exit_code} | DURATION_S: {dur} | TIMED_OUT: {timed_out}\n"
                    f"=== STDOUT ({len(full_stdout)} chars) ===\n{full_stdout}\n"
                    f"=== STDERR ({len(full_stderr)} chars) ===\n{full_stderr}\n",
                    encoding="utf-8",
                )
                full_log_rel = f".orchestrator/logs/{log_name}"
                res._full_output_path = full_log_rel  # type: ignore[attr-defined]
                res._stdout_truncated = stdout_truncated  # type: ignore[attr-defined]
                res._stderr_truncated = stderr_truncated  # type: ignore[attr-defined]
            except Exception:
                pass

        laya_post_meta: Optional[Dict[str, Any]] = None
        if self.laya_supervisor is not None and self.laya_supervisor.is_enabled():
            laya_post_dec, laya_post_guid = self.laya_supervisor.supervise_powershell_post(
                command=cmd_clean,
                phase_id=phase_id,
                exit_code=exit_code,
                stdout=full_stdout,
                stderr=full_stderr,
                timed_out=timed_out,
            )
            laya_post_meta = {
                "mode": self.laya_supervisor.mode,
                "ok": laya_post_dec.ok,
                "outcome": laya_post_dec.outcome,
                "route": laya_post_dec.route,
                "abstain": laya_post_dec.abstain,
                "unbound": laya_post_dec.unbound,
                "latency_ms": laya_post_dec.latency_ms,
                "requires_attention": laya_post_guid.requires_attention,
                "advisory_note": laya_post_guid.advisory_note,
                "error_kind": laya_post_dec.error_kind,
            }
            if laya_post_guid.requires_attention:
                self.events.emit(EventType.LOG, laya_post_guid.advisory_note, level="warning")

        terminal_meta: Dict[str, Any] = {
            "profile": profile,
            "shell": resolved_shell,
            "risk_level": risk_level,
            "policy_tier": policy_decision.tier.value,
            "approval_decision": approval_decision,
            "timed_out": timed_out,
            "stopped_by_user": stopped_by_user,
            "process_tree_killed": tree_killed,
            "job_object_assigned": job_assigned,
            "audit_log": f".orchestrator/logs/{self.AUDIT_FILENAME}",
        }
        if laya_pre_meta is not None:
            terminal_meta["laya_pre"] = laya_pre_meta
        if laya_post_meta is not None:
            terminal_meta["laya_post"] = laya_post_meta
        res._terminal_meta = terminal_meta  # type: ignore[attr-defined]

        audit_rec: Dict[str, Any] = {
            "phase_id": phase_id,
            "profile": profile,
            "shell": resolved_shell,
            "cwd": str(self.workspace_root),
            "command": cmd_clean,
            "risk_level": risk_level,
            "risk_reasons": risk_reasons,
            "policy_tier": policy_decision.tier.value,
            "approval_decision": approval_decision,
            "approval_note": approval_note,
            "exit_code": exit_code,
            "passed": res.passed,
            "duration_s": dur,
            "timed_out": timed_out,
            "stopped_by_user": stopped_by_user,
            "process_tree_killed": tree_killed,
            "job_object_assigned": job_assigned,
            "full_output_path": full_log_rel,
        }
        if laya_pre_meta is not None:
            audit_rec["laya_pre"] = laya_pre_meta
        if laya_post_meta is not None:
            audit_rec["laya_post"] = laya_post_meta
        self.append_audit_record(audit_rec)

        status_lbl = "OK" if res.passed else ("TIMEOUT" if timed_out else ("STOPPED" if stopped_by_user else f"EXIT {exit_code}"))
        self.events.emit(
            EventType.TERMINAL_EXECUTED,
            f"[TERMINAL/{profile}] ({resolved_shell}) {status_lbl} in {dur}s: {self.sanitize_text(cmd_clean)[:120]}",
            data=res._terminal_meta,  # type: ignore[attr-defined]
            level="success" if res.passed else "warning",
        )
        return res
