"""
Stage 1 regression & security hardening tests for LAPO v1.6.5:
- Fail-closed Win32 Job Object suspended launcher (`CreateProcessW(CREATE_SUSPENDED)` ->
  `AssignProcessToJobObject` -> `IsProcessInJob` -> `ResumeThread`)
- 4-tier application-level terminal command policy (`HARD_DENY`, `MANDATORY_APPROVAL`,
  `UNCERTAIN_ROUTE_REVIEW`, `ALLOW_WITHIN_CAPABILITY`)
- Control-plane READ + WRITE blocking (`.orchestrator/`, external `state_dir`, relative
  traversals, symlinks, `quarantine/`, `terminal_audit.jsonl`) with narrow read-only
  exception for `.orchestrator/logs/terminal_<name>.log`
- Process-creation / Job-Object escape broker blocking (`Win32_Process.Create`,
  `schtasks /create|/run`, `Register-ScheduledTask`, `sc create`, `New-Service`,
  `WScript.Shell` / `Shell.Application`) while keeping read-only queries allowed
- Real Windows integration tests for suspended Job Object containment and tree kill
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, List, Tuple

import pytest

from lapo.config import RuntimeConfig, StateStorageConfig, TerminalConfig
from lapo.core.process_tree import (
    JobObjectContainmentError,
    _WindowsJobObject,
    kill_process_tree,
    spawn_win32_suspended_in_job,
)
from lapo.core.terminal_runner import TerminalRunner
from lapo.core.terminal_security import (
    TerminalApprovalRequest,
    TerminalPolicyTier,
    analyze_command_risk,
    classify_terminal_policy,
    is_process_escape_command,
    is_protected_orchestrator_access,
)
from lapo.supervision.models import LayaConfig, PowerShellPreDecision
from lapo.supervision.policy import merge_powershell_pre_policy


def _make_runner(
    tmp_path: Path,
    *,
    profile: str = "trusted_full_access",
    trusted_ack: bool = True,
    shell: str | None = None,
    state_dir: Path | None = None,
    laya_supervisor: Any = None,
) -> Tuple[RuntimeConfig, TerminalRunner]:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    if state_dir is not None:
        state_dir.mkdir(parents=True, exist_ok=True)
        storage = StateStorageConfig(storage_mode="custom_dir", custom_state_dir=str(state_dir))
    else:
        storage = StateStorageConfig(storage_mode="workspace")
    cfg = RuntimeConfig(
        workspace_dir=ws,
        state_storage=storage,
        terminal=TerminalConfig(
            profile=profile,
            trusted_full_access_acknowledged=trusted_ack,
            shell=shell or ("powershell" if sys.platform == "win32" else "bash"),
            command_timeout_s=30,
            redact_secrets=True,
        ),
    )
    cfg.ensure_orchestrator_dirs()
    runner = TerminalRunner(cfg, laya_supervisor=laya_supervisor)
    return cfg, runner


class _StubLayaSupervisor:
    def __init__(self, decision: PowerShellPreDecision, config: LayaConfig) -> None:
        self._decision = decision
        self._config = config
        self.mode = config.mode

    def is_enabled(self) -> bool:
        return self._config.enabled

    def supervise_powershell_pre(
        self,
        *,
        command: str,
        cwd: str,
        phase_id: int,
        phase_title: str = "",
        objective: str = "",
        deterministic_risk: str = "LOW",
        deterministic_reasons: List[str] | None = None,
    ):
        pol = merge_powershell_pre_policy(
            deterministic_risk=deterministic_risk,
            deterministic_reasons=deterministic_reasons or [],
            decision=self._decision,
            config=self._config,
        )
        return self._decision, pol

    def supervise_powershell_post(self, **_kwargs):
        from lapo.supervision.models import PowerShellPostDecision
        from lapo.supervision.policy import PostExecutionGuidance

        return (
            PowerShellPostDecision(ok=True, outcome="CLEAN", route="auto"),
            PostExecutionGuidance(outcome="CLEAN", requires_attention=False, advisory_note="stub"),
        )


# ---------------------------------------------------------------------------
# 1. Control-Plane Read & Write Restrictions (Application Policy)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cmd",
    [
        "Get-Content .orchestrator/locks.json",
        "cat .orchestrator/state.json",
        "type .orchestrator\\logs\\terminal_audit.jsonl",
        "Get-Content .orchestrator\\logs\\laya_supervision.jsonl",
        "ls .orchestrator",
        "Get-ChildItem .orchestrator\\quarantine",
        "cat .orchestrator/logs/terminal_*.log",
        "Remove-Item .orchestrator/logs/terminal_run1.log",
        "echo hi > .orchestrator/logs/terminal_run1.log",
        "cat ./sub/../.orchestrator/phase_execution_plan.json",
        "python -c \"print(open('locks.json').read())\"",
    ],
)
def test_protected_orchestrator_access_blocks_read_and_write(tmp_path: Path, cmd: str) -> None:
    ws = tmp_path / "ws"
    (ws / ".orchestrator" / "logs").mkdir(parents=True, exist_ok=True)
    (ws / "sub").mkdir(parents=True, exist_ok=True)
    blocked, reason = is_protected_orchestrator_access(
        cmd,
        workspace_root=ws,
        state_dir=ws / ".orchestrator",
    )
    assert blocked is True, f"Expected control-plane block for: {cmd}"
    assert reason


def test_protected_orchestrator_access_blocks_external_state_dir(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ext_state = tmp_path / "ext_lapo_state"
    (ext_state / "logs").mkdir(parents=True, exist_ok=True)
    ws.mkdir(parents=True, exist_ok=True)

    blocked_state, _ = is_protected_orchestrator_access(
        f"Get-Content \"{ext_state / 'locks.json'}\"",
        workspace_root=ws,
        state_dir=ext_state,
    )
    assert blocked_state is True

    blocked_audit, _ = is_protected_orchestrator_access(
        f"Get-Content \"{ext_state / 'logs' / 'terminal_audit.jsonl'}\"",
        workspace_root=ws,
        state_dir=ext_state,
    )
    assert blocked_audit is True

    # Narrow read-only exception for terminal_<name>.log inside external state_dir/logs
    allowed_log, _ = is_protected_orchestrator_access(
        f"Get-Content \"{ext_state / 'logs' / 'terminal_phase1.log'}\"",
        workspace_root=ws,
        state_dir=ext_state,
    )
    assert allowed_log is False


def test_protected_orchestrator_allows_narrow_readonly_terminal_log(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / ".orchestrator" / "logs").mkdir(parents=True, exist_ok=True)
    blocked, reason = is_protected_orchestrator_access(
        "Get-Content .orchestrator/logs/terminal_20261225_01.log",
        workspace_root=ws,
        state_dir=ws / ".orchestrator",
    )
    assert blocked is False, f"Unexpected block: {reason}"


def test_protected_orchestrator_blocks_symlink_escape_to_state_dir(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    orch = ws / ".orchestrator"
    orch.mkdir(parents=True, exist_ok=True)
    (orch / "locks.json").write_text("{}", encoding="utf-8")
    link_path = ws / "sneaky_link"
    try:
        link_path.symlink_to(orch, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation unavailable in this environment: {exc}")

    blocked, reason = is_protected_orchestrator_access(
        "Get-Content sneaky_link/locks.json",
        workspace_root=ws,
        state_dir=orch,
    )
    assert blocked is True
    assert reason


# ---------------------------------------------------------------------------
# 2. Process-Escape Broker Guard (Application Policy)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cmd",
    [
        "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='calc.exe'}",
        "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList 'notepad.exe'",
        "([wmiclass]'Win32_Process').Create('cmd.exe /c whoami')",
        "wmic process call create \"powershell.exe -NoP\"",
        "schtasks /create /tn evil /tr calc.exe /sc once /st 23:59",
        "schtasks /run /tn existing_task",
        "Register-ScheduledTask -TaskName t -Action (New-ScheduledTaskAction -Execute calc.exe)",
        "Start-ScheduledTask -TaskName t",
        "sc create EvilSvc binPath= C:\\evil.exe",
        "New-Service -Name EvilSvc -BinaryPathName C:\\evil.exe",
        "$s = New-Object -ComObject WScript.Shell; $s.Run('calc.exe')",
        "(New-Object -ComObject Shell.Application).ShellExecute('calc.exe')",
    ],
)
def test_process_escape_guard_blocks_out_of_job_brokers(cmd: str) -> None:
    blocked, reason = is_process_escape_command(cmd)
    assert blocked is True, f"Expected process-escape block for: {cmd}"
    assert reason


@pytest.mark.parametrize(
    "cmd",
    [
        "Get-CimInstance Win32_OperatingSystem",
        "Get-CimInstance Win32_Process | Select-Object -First 5 Name,ProcessId",
        "schtasks /query /fo LIST",
        "Get-ScheduledTask | Select-Object -First 5 TaskName",
        "python -m pytest -q",
    ],
)
def test_process_escape_guard_allows_readonly_queries(cmd: str) -> None:
    blocked, reason = is_process_escape_command(cmd)
    assert blocked is False, f"Read-only query should not be blocked: {cmd} ({reason})"


# ---------------------------------------------------------------------------
# 3. 4-Tier Policy & Trusted-Mode Mandatory Approval Gate
# ---------------------------------------------------------------------------
def test_four_tier_policy_classification_and_laya_separation() -> None:
    cfg_active = LayaConfig(mode="active", apply_powershell_guard=True, block_destructive=False)

    # Tier 1: HARD_DENY (control-plane or process escape)
    d1 = classify_terminal_policy(
        command="schtasks /create /tn a /tr b /sc once /st 00:00",
        deterministic_risk="LOW",
        deterministic_reasons=[],
    )
    assert d1.tier == TerminalPolicyTier.HARD_DENY
    assert d1.code == "TERMINAL_PROCESS_ESCAPE_GUARD"

    # Tier 2: MANDATORY_APPROVAL (Laya DESTRUCTIVE with block_destructive=False)
    dest_dec = PowerShellPreDecision(
        ok=True, risk_category="DESTRUCTIVE", decision="REQUIRE_USER_APPROVAL", route="auto"
    )
    pol_dest = merge_powershell_pre_policy(
        deterministic_risk="LOW", deterministic_reasons=[], decision=dest_dec, config=cfg_active
    )
    assert pol_dest.mandatory_approval is True
    assert pol_dest.uncertain_route_review is False
    assert pol_dest.policy_tier == "mandatory_approval"

    # Tier 3: UNCERTAIN_ROUTE_REVIEW (Laya ALLOW with route=review)
    uncertain_dec = PowerShellPreDecision(
        ok=True, risk_category="SCOPED_WRITE", decision="ALLOW", route="review"
    )
    pol_unc = merge_powershell_pre_policy(
        deterministic_risk="LOW", deterministic_reasons=[], decision=uncertain_dec, config=cfg_active
    )
    assert pol_unc.force_approval is True
    assert pol_unc.mandatory_approval is False
    assert pol_unc.uncertain_route_review is True
    assert pol_unc.policy_tier == "uncertain_route_review"

    # Tier 4: ALLOW_WITHIN_CAPABILITY
    allow_dec = PowerShellPreDecision(
        ok=True, risk_category="READ_ONLY", decision="ALLOW", route="auto", abstain=False, unbound=False
    )
    pol_ok = merge_powershell_pre_policy(
        deterministic_risk="LOW", deterministic_reasons=[], decision=allow_dec, config=cfg_active
    )
    assert pol_ok.force_approval is False
    assert pol_ok.mandatory_approval is False
    assert pol_ok.uncertain_route_review is False
    assert pol_ok.policy_tier == "allow_within_capability"


def test_trusted_full_access_enforces_mandatory_approval_and_allows_uncertain_review(
    tmp_path: Path,
) -> None:
    # 1. Deterministic HIGH risk in trusted_full_access without approval callback -> fail-closed
    _cfg1, runner1 = _make_runner(tmp_path / "t1", profile="trusted_full_access", trusted_ack=True)
    with pytest.raises(PermissionError, match="TERMINAL_APPROVAL_UNAVAILABLE"):
        runner1.run_full_access_command("rm -rf /tmp/nonexistent_lapo_test", env={}, phase_id=1)
    assert runner1.read_audit_records()[-1]["policy_tier"] == "mandatory_approval"
    assert runner1.read_audit_records()[-1]["approval_decision"] == "blocked_no_approver"

    # 2. Laya MANDATORY_APPROVAL in trusted_full_access -> prompts callback & blocks on deny
    seen: List[TerminalApprovalRequest] = []

    def _deny_cb(req: TerminalApprovalRequest) -> Tuple[bool, str]:
        seen.append(req)
        return False, "Operator rejected high-risk command"

    laya_dest = _StubLayaSupervisor(
        PowerShellPreDecision(
            ok=True, risk_category="DESTRUCTIVE", decision="REQUIRE_USER_APPROVAL", route="auto"
        ),
        LayaConfig(mode="active", apply_powershell_guard=True, block_destructive=False),
    )
    _cfg2, runner2 = _make_runner(
        tmp_path / "t2",
        profile="trusted_full_access",
        trusted_ack=True,
        laya_supervisor=laya_dest,
    )
    with pytest.raises(PermissionError, match="TERMINAL_COMMAND_DENIED_BY_USER"):
        runner2.run_full_access_command(
            "echo risky_semantic_cmd",
            env=dict(os.environ),
            phase_id=1,
            approval_callback=_deny_cb,
        )
    assert len(seen) == 1
    assert runner2.read_audit_records()[-1]["policy_tier"] == "mandatory_approval"

    # 3. Laya UNCERTAIN_ROUTE_REVIEW in trusted_full_access -> passes with audit (no stall)
    laya_unc = _StubLayaSupervisor(
        PowerShellPreDecision(
            ok=True, risk_category="SCOPED_WRITE", decision="ALLOW", route="review"
        ),
        LayaConfig(mode="active", apply_powershell_guard=True, block_destructive=False),
    )
    _cfg3, runner3 = _make_runner(
        tmp_path / "t3",
        profile="trusted_full_access",
        trusted_ack=True,
        laya_supervisor=laya_unc,
    )
    res = runner3.run_full_access_command("echo uncertain_but_allowed", env=dict(os.environ), phase_id=1)
    assert res.passed is True
    assert "uncertain_but_allowed" in res.stdout
    meta = getattr(res, "_terminal_meta", {})
    assert meta.get("policy_tier") == "uncertain_route_review"
    assert meta.get("approval_decision") == "auto_trusted_uncertain_review"


def test_runner_hard_blocks_process_escape_before_spawn(tmp_path: Path) -> None:
    _cfg, runner = _make_runner(tmp_path, profile="trusted_full_access", trusted_ack=True)
    with pytest.raises(PermissionError, match="TERMINAL_PROCESS_ESCAPE_GUARD"):
        runner.run_full_access_command(
            "schtasks /create /tn lapo_test /tr calc.exe /sc once /st 23:59",
            env={},
            phase_id=1,
        )
    rec = runner.read_audit_records()[-1]
    assert rec["policy_tier"] == "hard_deny"
    assert rec["approval_decision"] == "blocked_process_escape_guard"


# ---------------------------------------------------------------------------
# 4. Fail-Closed Win32 Job Object Containment (Unit / Mocked Fault Injection)
# ---------------------------------------------------------------------------
def test_runner_fails_closed_when_win32_job_object_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only Win32 Job Object fail-closed test")

    _cfg, runner = _make_runner(tmp_path, profile="trusted_full_access", trusted_ack=True)

    class _BrokenJob:
        is_available = False
        last_error_message = "simulated CreateJobObjectW failure"

        def close(self) -> None:
            return

    monkeypatch.setattr("lapo.core.terminal_runner._WindowsJobObject", _BrokenJob)
    with pytest.raises(PermissionError, match="TERMINAL_JOB_OBJECT_CONTAINMENT_FAILED"):
        runner.run_full_access_command("echo should_never_run", env=dict(os.environ), phase_id=1)

    rec = runner.read_audit_records()[-1]
    assert rec["approval_decision"] == "blocked_job_object_containment"
    assert rec["job_object_assigned"] is False


def test_suspended_launcher_terminates_and_raises_if_assign_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only Win32 suspended launcher test")

    marker = tmp_path / "must_not_exist.txt"
    job = _WindowsJobObject()
    assert job.is_available

    def _fail_assign(_proc_handle: int) -> bool:
        job.last_error_message = "simulated AssignProcessToJobObject failure"
        return False

    monkeypatch.setattr(job, "assign_process_handle", _fail_assign)
    try:
        with pytest.raises(JobObjectContainmentError, match="Refusing to resume"):
            spawn_win32_suspended_in_job(
                [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; Path({str(marker)!r}).write_text('RAN')",
                ],
                cwd=tmp_path,
                env=dict(os.environ),
                win_job=job,
            )
    finally:
        job.close()

    time.sleep(0.2)
    assert not marker.exists(), "Suspended process must NEVER execute user code if Job assignment fails!"


# ---------------------------------------------------------------------------
# 5. Real Windows Integration Tests (Suspended Job Object + Tree Kill)
# ---------------------------------------------------------------------------
def _win32_is_pid_alive(pid: int) -> bool:
    if pid <= 0 or sys.platform != "win32":
        return False
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    h = kernel32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == 259
    finally:
        kernel32.CloseHandle(h)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only Job Object integration test")
def test_real_windows_suspended_job_assign_verify_and_grandchild_kill(tmp_path: Path) -> None:
    pid_file = tmp_path / "pids.json"
    script = tmp_path / "spawn_grandchild.py"
    script.write_text(
        "import json, subprocess, sys, time\n"
        "from pathlib import Path\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"Path({str(pid_file)!r}).write_text(json.dumps({{'child': gc.pid}}), encoding='utf-8')\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    job = _WindowsJobObject()
    assert job.is_available
    proc = None
    try:
        proc = spawn_win32_suspended_in_job(
            [sys.executable, str(script)],
            cwd=tmp_path,
            env=dict(os.environ),
            win_job=job,
        )
        # Verify the resumed process is actively inside the Job Object via Win32 API
        assert proc._h_process is not None
        assert job.verify_process_in_job(proc._h_process) is True

        deadline = time.monotonic() + 8.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pid_file.is_file(), "Child script did not spawn grandchild before timeout"
        gc_pid = int(json.loads(pid_file.read_text(encoding="utf-8"))["child"])
        assert _win32_is_pid_alive(gc_pid)

        assert kill_process_tree(proc, win_job=job) is True

        wait_dead = time.monotonic() + 3.0
        while _win32_is_pid_alive(gc_pid) and time.monotonic() < wait_dead:
            time.sleep(0.05)
        assert not _win32_is_pid_alive(gc_pid), f"Grandchild PID {gc_pid} survived Job Object termination!"
    finally:
        if proc is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
            try:
                proc.stderr.close()
            except Exception:
                pass
            proc.close_handles()
        job.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only end-to-end TerminalRunner test")
def test_real_windows_terminal_runner_end_to_end_with_job_object(tmp_path: Path) -> None:
    _cfg, runner = _make_runner(tmp_path, profile="trusted_full_access", trusted_ack=True)
    res = runner.run_full_access_command(
        "Write-Output 'STAGE1_OK'",
        env=dict(os.environ),
        phase_id=1,
    )
    assert res.passed is True
    assert "STAGE1_OK" in res.stdout
    meta = getattr(res, "_terminal_meta", {})
    assert meta.get("job_object_assigned") is True
    assert meta.get("policy_tier") == "allow_within_capability"
