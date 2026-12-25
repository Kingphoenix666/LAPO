"""
Cross-platform Process Tree containment & termination (Win32 Suspended-Launch Job Object
/ POSIX killpg) and shell resolution with automatic Windows UAC elevation fallback (`WinError 740`).
"""

from __future__ import annotations

import ctypes
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


_ELEVATION_BLOCKED_EXES: Set[str] = set()

_PS_UTF8_PREAMBLE = (
    "$__lapoUtf8 = New-Object System.Text.UTF8Encoding $false; "
    "try { [Console]::InputEncoding = $__lapoUtf8 } catch {}; "
    "try { [Console]::OutputEncoding = $__lapoUtf8 } catch {}; "
    "$OutputEncoding = $__lapoUtf8; "
    "$PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'; "
    "$PSDefaultParameterValues['Set-Content:Encoding'] = 'utf8'; "
)


class JobObjectContainmentError(RuntimeError):
    """Raised when fail-closed Win32 Job Object containment cannot be established or verified."""


def _format_win32_error(err_code: int) -> str:
    if sys.platform != "win32" or not err_code:
        return f"winerror={err_code}"
    try:
        return f"winerror={err_code} ({ctypes.FormatError(err_code).strip()})"
    except Exception:
        return f"winerror={err_code}"


class _WindowsJobObject:
    """
    Wraps a Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and NO breakaway
    flags (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` and `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`
    are intentionally omitted).

    Paired with `spawn_win32_suspended_in_job()`, this ensures every spawned shell and
    all direct child/grandchild processes are assigned and verified via `IsProcessInJob`
    before the primary thread executes its first instruction.
    """

    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    def __init__(self) -> None:
        self._handle: Optional[int] = None
        self._kernel32: Any = None
        self.last_error: Optional[int] = None
        self.last_error_message: str = ""
        if sys.platform != "win32":
            return

        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.IsProcessInJob.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.BOOL),
        ]
        kernel32.IsProcessInJob.restype = wintypes.BOOL
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        self._kernel32 = kernel32
        job_handle = kernel32.CreateJobObjectW(None, None)
        if not job_handle:
            err = ctypes.get_last_error()
            self.last_error = err
            self.last_error_message = f"CreateJobObjectW failed: {_format_win32_error(err)}"
            return

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # Explicitly set ONLY KILL_ON_JOB_CLOSE (no BREAKAWAY_OK / SILENT_BREAKAWAY_OK).
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            job_handle,
            self.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = ctypes.get_last_error()
            self.last_error = err
            self.last_error_message = f"SetInformationJobObject failed: {_format_win32_error(err)}"
            kernel32.CloseHandle(job_handle)
            return

        self._handle = int(job_handle)

    @property
    def is_available(self) -> bool:
        return self._handle is not None and self._kernel32 is not None

    def verify_process_in_job(self, proc_handle: int) -> bool:
        if not self.is_available or not proc_handle:
            return False
        from ctypes import wintypes

        in_job = wintypes.BOOL(False)
        ok = bool(self._kernel32.IsProcessInJob(proc_handle, self._handle, ctypes.byref(in_job)))
        if not ok:
            err = ctypes.get_last_error()
            self.last_error = err
            self.last_error_message = f"IsProcessInJob failed: {_format_win32_error(err)}"
            return False
        if not bool(in_job.value):
            self.last_error = 0
            self.last_error_message = "IsProcessInJob returned False after AssignProcessToJobObject"
            return False
        return True

    def assign_process_handle(self, proc_handle: int) -> bool:
        """Assign an open process handle to this Job Object and verify with `IsProcessInJob`."""
        if not self.is_available or not proc_handle:
            if not self.last_error_message:
                self.last_error_message = "Win32 Job Object is unavailable"
            return False
        ok = bool(self._kernel32.AssignProcessToJobObject(self._handle, proc_handle))
        if not ok:
            err = ctypes.get_last_error()
            self.last_error = err
            self.last_error_message = f"AssignProcessToJobObject failed: {_format_win32_error(err)}"
            return False
        return self.verify_process_in_job(proc_handle)

    def assign_pid(self, pid: int) -> bool:
        if not self.is_available or pid <= 0:
            return False
        proc_handle = self._kernel32.OpenProcess(
            self.PROCESS_SET_QUOTA | self.PROCESS_TERMINATE | self.PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            int(pid),
        )
        if not proc_handle:
            err = ctypes.get_last_error()
            self.last_error = err
            self.last_error_message = f"OpenProcess(pid={pid}) failed: {_format_win32_error(err)}"
            return False
        try:
            return self.assign_process_handle(int(proc_handle))
        finally:
            self._kernel32.CloseHandle(proc_handle)

    def terminate(self, exit_code: int = 1) -> bool:
        if not self.is_available:
            return False
        return bool(self._kernel32.TerminateJobObject(self._handle, int(exit_code)))

    def close(self) -> None:
        if self._handle is not None and self._kernel32 is not None:
            try:
                self._kernel32.CloseHandle(self._handle)
            finally:
                self._handle = None


class Win32JobProcess:
    """
    Minimal `subprocess.Popen`-compatible handle wrapper returned by
    `spawn_win32_suspended_in_job()` after verified Job Object assignment and thread resume.
    """

    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102
    INFINITE = 0xFFFFFFFF

    def __init__(
        self,
        *,
        pid: int,
        h_process: int,
        stdout: Any,
        stderr: Any,
        kernel32: Any,
        cmd: List[str],
    ) -> None:
        self.pid: int = int(pid)
        self._h_process: Optional[int] = int(h_process)
        self.stdout: Any = stdout
        self.stderr: Any = stderr
        self._kernel32: Any = kernel32
        self._cmd: List[str] = list(cmd)
        self.returncode: Optional[int] = None

    def _read_exit_code_and_close(self) -> int:
        from ctypes import wintypes

        if self.returncode is not None:
            return self.returncode
        code = wintypes.DWORD(1)
        if self._h_process is not None and self._kernel32 is not None:
            if not self._kernel32.GetExitCodeProcess(self._h_process, ctypes.byref(code)):
                code = wintypes.DWORD(1)
            self.close_handles()
        self.returncode = int(code.value)
        return self.returncode

    def poll(self) -> Optional[int]:
        if self.returncode is not None:
            return self.returncode
        if self._h_process is None or self._kernel32 is None:
            self.returncode = -1
            return self.returncode
        wait_res = int(self._kernel32.WaitForSingleObject(self._h_process, 0))
        if wait_res == self.WAIT_OBJECT_0:
            return self._read_exit_code_and_close()
        return None

    def wait(self, timeout: Optional[float] = None) -> int:
        if self.returncode is not None:
            return self.returncode
        if self._h_process is None or self._kernel32 is None:
            self.returncode = -1
            return self.returncode
        timeout_ms = self.INFINITE if timeout is None else max(0, int(float(timeout) * 1000))
        wait_res = int(self._kernel32.WaitForSingleObject(self._h_process, timeout_ms))
        if wait_res == self.WAIT_TIMEOUT:
            raise subprocess.TimeoutExpired(self._cmd, timeout or 0)
        return self._read_exit_code_and_close()

    def kill(self) -> None:
        if self._h_process is not None and self._kernel32 is not None and self.returncode is None:
            try:
                self._kernel32.TerminateProcess(self._h_process, 1)
            except Exception:
                pass

    def close_handles(self) -> None:
        if self._h_process is not None and self._kernel32 is not None:
            try:
                self._kernel32.CloseHandle(self._h_process)
            except Exception:
                pass
            finally:
                self._h_process = None

    def __del__(self) -> None:
        self.close_handles()


def _build_win32_unicode_env_block(env: Optional[Dict[str, str]]) -> Optional[Any]:
    if env is None:
        return None
    items = [f"{k}={v}" for k, v in env.items()]
    raw_str = ("\x00".join(items) + "\x00\x00") if items else "\x00\x00"
    raw_bytes = raw_str.encode("utf-16-le")
    return ctypes.create_string_buffer(raw_bytes, len(raw_bytes))


def spawn_win32_suspended_in_job(
    argv: List[str],
    *,
    cwd: Optional[Path | str],
    env: Optional[Dict[str, str]],
    win_job: _WindowsJobObject,
) -> Win32JobProcess:
    """
    Fail-closed Win32 process launcher enforcing the exact sequence:
        CreateProcessW(CREATE_SUSPENDED) -> AssignProcessToJobObject -> IsProcessInJob -> ResumeThread

    - Retains the primary thread handle until Job Object assignment and `IsProcessInJob`
      verification succeed.
    - Preserves `OSError(..., winerror=740)` from `CreateProcessW` so shell elevation
      fallback (`_spawn_shell_with_fallback`) continues to work seamlessly.
    - On any Job Object / verification / resume failure, terminates the suspended process,
      closes all handles, and raises `JobObjectContainmentError`.
    """
    if sys.platform != "win32":
        raise JobObjectContainmentError("spawn_win32_suspended_in_job is only supported on Windows.")
    if win_job is None or not win_job.is_available:
        detail = getattr(win_job, "last_error_message", "") if win_job is not None else "win_job is None"
        raise JobObjectContainmentError(
            f"Win32 Job Object is unavailable; refusing uncontained execution ({detail or 'init failed'})."
        )

    import msvcrt
    from ctypes import wintypes

    CREATE_SUSPENDED = 0x00000004
    CREATE_NEW_PROCESS_GROUP = 0x00000200
    CREATE_UNICODE_ENVIRONMENT = 0x00000400
    STARTF_USESTDHANDLES = 0x00000100
    HANDLE_FLAG_INHERIT = 0x00000001
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x00000080
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    RESUME_FAILED = 0xFFFFFFFF

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    kernel32.CreatePipe.restype = wintypes.BOOL
    kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    kernel32.SetHandleInformation.restype = wintypes.BOOL
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    def _safe_close(handle: Optional[int]) -> None:
        if handle and handle != INVALID_HANDLE_VALUE:
            try:
                kernel32.CloseHandle(handle)
            except Exception:
                pass

    sa = _SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
    sa.lpSecurityDescriptor = None
    sa.bInheritHandle = True

    stdout_r = wintypes.HANDLE(0)
    stdout_w = wintypes.HANDLE(0)
    stderr_r = wintypes.HANDLE(0)
    stderr_w = wintypes.HANDLE(0)
    stdin_h: Optional[int] = None

    try:
        if not kernel32.CreatePipe(ctypes.byref(stdout_r), ctypes.byref(stdout_w), ctypes.byref(sa), 0):
            err = ctypes.get_last_error()
            raise JobObjectContainmentError(f"CreatePipe(stdout) failed: {_format_win32_error(err)}")
        if not kernel32.SetHandleInformation(stdout_r, HANDLE_FLAG_INHERIT, 0):
            err = ctypes.get_last_error()
            raise JobObjectContainmentError(f"SetHandleInformation(stdout_r) failed: {_format_win32_error(err)}")

        if not kernel32.CreatePipe(ctypes.byref(stderr_r), ctypes.byref(stderr_w), ctypes.byref(sa), 0):
            err = ctypes.get_last_error()
            raise JobObjectContainmentError(f"CreatePipe(stderr) failed: {_format_win32_error(err)}")
        if not kernel32.SetHandleInformation(stderr_r, HANDLE_FLAG_INHERIT, 0):
            err = ctypes.get_last_error()
            raise JobObjectContainmentError(f"SetHandleInformation(stderr_r) failed: {_format_win32_error(err)}")

        raw_stdin = kernel32.CreateFileW(
            "NUL",
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ctypes.byref(sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if not raw_stdin or raw_stdin == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise JobObjectContainmentError(f"CreateFileW(NUL) failed: {_format_win32_error(err)}")
        stdin_h = int(raw_stdin)

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(_STARTUPINFOW)
        si.dwFlags = STARTF_USESTDHANDLES
        si.hStdInput = stdin_h
        si.hStdOutput = stdout_w
        si.hStdError = stderr_w

        pi = _PROCESS_INFORMATION()
        cmdline = subprocess.list2cmdline([str(a) for a in argv])
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        env_buf = _build_win32_unicode_env_block(env)
        creation_flags = CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP
        if env_buf is not None:
            creation_flags |= CREATE_UNICODE_ENVIRONMENT
        cwd_str = str(cwd) if cwd is not None else None

        ok = kernel32.CreateProcessW(
            None,
            cmd_buf,
            None,
            None,
            True,
            creation_flags,
            ctypes.byref(env_buf) if env_buf is not None else None,
            cwd_str,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        create_err = ctypes.get_last_error() if not ok else 0
    except Exception:
        _safe_close(stdin_h)
        _safe_close(int(stdout_w.value) if stdout_w.value else None)
        _safe_close(int(stderr_w.value) if stderr_w.value else None)
        _safe_close(int(stdout_r.value) if stdout_r.value else None)
        _safe_close(int(stderr_r.value) if stderr_r.value else None)
        raise

    # Parent always closes child pipe ends immediately after CreateProcessW returns.
    _safe_close(stdin_h)
    _safe_close(int(stdout_w.value) if stdout_w.value else None)
    _safe_close(int(stderr_w.value) if stderr_w.value else None)

    if not ok:
        _safe_close(int(stdout_r.value) if stdout_r.value else None)
        _safe_close(int(stderr_r.value) if stderr_r.value else None)
        raise OSError(None, ctypes.FormatError(create_err).strip(), None, create_err)

    h_process = int(pi.hProcess)
    h_thread = int(pi.hThread)
    pid = int(pi.dwProcessId)

    # Step 2 & 3: AssignProcessToJobObject + IsProcessInJob while primary thread is SUSPENDED.
    if not win_job.assign_process_handle(h_process):
        detail = win_job.last_error_message or "AssignProcessToJobObject / IsProcessInJob failed"
        try:
            kernel32.TerminateProcess(h_process, 1)
        except Exception:
            pass
        _safe_close(h_thread)
        _safe_close(h_process)
        _safe_close(int(stdout_r.value) if stdout_r.value else None)
        _safe_close(int(stderr_r.value) if stderr_r.value else None)
        raise JobObjectContainmentError(
            f"Refusing to resume process pid={pid}: {detail}"
        )

    # Step 4: Resume primary thread only AFTER verified Job Object containment.
    prev_suspend_count = int(kernel32.ResumeThread(h_thread))
    if prev_suspend_count == RESUME_FAILED:
        err = ctypes.get_last_error()
        try:
            win_job.terminate(1)
        except Exception:
            pass
        try:
            kernel32.TerminateProcess(h_process, 1)
        except Exception:
            pass
        _safe_close(h_thread)
        _safe_close(h_process)
        _safe_close(int(stdout_r.value) if stdout_r.value else None)
        _safe_close(int(stderr_r.value) if stderr_r.value else None)
        raise JobObjectContainmentError(
            f"ResumeThread failed for pid={pid}: {_format_win32_error(err)}"
        )

    _safe_close(h_thread)

    # Wrap parent read-end pipe handles into Python UTF-8 text streams.
    stdout_stream: Any = None
    stderr_stream: Any = None
    stdout_r_val: Optional[int] = int(stdout_r.value) if stdout_r.value else None
    stderr_r_val: Optional[int] = int(stderr_r.value) if stderr_r.value else None
    try:
        assert stdout_r_val is not None and stderr_r_val is not None
        out_fd = msvcrt.open_osfhandle(stdout_r_val, os.O_RDONLY)
        stdout_r_val = None  # ownership transferred to CRT fd
        stdout_stream = os.fdopen(out_fd, "r", encoding="utf-8", errors="replace")

        err_fd = msvcrt.open_osfhandle(stderr_r_val, os.O_RDONLY)
        stderr_r_val = None  # ownership transferred to CRT fd
        stderr_stream = os.fdopen(err_fd, "r", encoding="utf-8", errors="replace")
    except Exception as wrap_err:
        if stdout_stream is not None:
            try:
                stdout_stream.close()
            except Exception:
                pass
        if stderr_stream is not None:
            try:
                stderr_stream.close()
            except Exception:
                pass
        _safe_close(stdout_r_val)
        _safe_close(stderr_r_val)
        try:
            win_job.terminate(1)
        except Exception:
            pass
        try:
            kernel32.TerminateProcess(h_process, 1)
        except Exception:
            pass
        _safe_close(h_process)
        raise JobObjectContainmentError(f"Failed to wrap Win32 pipe handles: {wrap_err}") from wrap_err

    return Win32JobProcess(
        pid=pid,
        h_process=h_process,
        stdout=stdout_stream,
        stderr=stderr_stream,
        kernel32=kernel32,
        cmd=argv,
    )


def kill_process_tree(proc: Any, win_job: Optional[_WindowsJobObject] = None) -> bool:
    """
    Terminates `proc` and ALL of its child/grandchild processes reliably on both
    Windows (Job Object -> taskkill /F /T fallback) and POSIX (killpg SIGTERM -> SIGKILL).
    """
    killed = False
    if sys.platform == "win32":
        if win_job is not None and win_job.is_available:
            try:
                killed = win_job.terminate(exit_code=1) or killed
            except Exception:
                pass
        if proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    shell=False,
                )
                killed = True
            except Exception:
                try:
                    proc.kill()
                    killed = True
                except Exception:
                    pass
    else:
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGTERM)
            killed = True
            deadline = time.monotonic() + 1.5
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if proc.poll() is None:
                os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
                killed = True
            except Exception:
                pass

    try:
        proc.wait(timeout=3)
    except Exception:
        pass
    return killed


def _build_powershell_argv(exe: str, command: str) -> List[str]:
    wrapped = (
        f"{_PS_UTF8_PREAMBLE}"
        "$global:LASTEXITCODE = 0; "
        f"{command}\n"
        "$__lapoOk = $?; "
        "if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE } "
        "elseif (-not $__lapoOk) { exit 1 } "
        "else { exit 0 }"
    )
    return [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", wrapped]


def resolve_shell_candidates(shell_pref: str, command: str) -> List[Tuple[List[str], str]]:
    """
    Returns an ordered list of `(argv, shell_name)` candidates.
    On Windows, `powershell` tries `pwsh` then `powershell.exe` (skipping any executable
    previously observed to require UAC elevation / WinError 740), and `auto` also includes
    `cmd.exe` as a final non-elevated fallback.
    """
    pref = (shell_pref or "auto").strip().lower()
    candidates: List[Tuple[List[str], str]] = []
    seen_exes: Set[str] = set()

    def _add(exe: Optional[str], argv_builder: Callable[[str], List[str]], label: Optional[str] = None) -> None:
        if not exe:
            return
        norm = str(Path(exe).resolve()).lower()
        if norm in seen_exes:
            return
        seen_exes.add(norm)
        candidates.append((argv_builder(exe), label or Path(exe).stem.lower()))

    def _add_powershell_candidates() -> None:
        pwsh_exe = shutil.which("pwsh")
        winps_exe = shutil.which("powershell") or shutil.which("powershell.exe")
        if pwsh_exe and str(Path(pwsh_exe).resolve()).lower() not in _ELEVATION_BLOCKED_EXES:
            _add(pwsh_exe, lambda e: _build_powershell_argv(e, command))
        if winps_exe and str(Path(winps_exe).resolve()).lower() not in _ELEVATION_BLOCKED_EXES:
            _add(winps_exe, lambda e: _build_powershell_argv(e, command))
        if not candidates:
            _add(pwsh_exe, lambda e: _build_powershell_argv(e, command))
            _add(winps_exe, lambda e: _build_powershell_argv(e, command))

    def _add_cmd_candidate() -> None:
        cmd_exe = os.environ.get("COMSPEC") or shutil.which("cmd") or shutil.which("cmd.exe")
        _add(cmd_exe, lambda e: [e, "/d", "/s", "/c", command], label="cmd")

    if pref == "auto":
        if sys.platform == "win32":
            _add_powershell_candidates()
            _add_cmd_candidate()
        else:
            _add(shutil.which("bash"), lambda e: [e, "-lc", command], label="bash")
            _add(shutil.which("zsh"), lambda e: [e, "-lc", command], label="zsh")
            _add(shutil.which("sh") or "/bin/sh", lambda e: [e, "-c", command], label="sh")
    elif pref == "powershell":
        _add_powershell_candidates()
        if not candidates:
            raise FileNotFoundError("PowerShell (`pwsh` / `powershell`) not found in PATH.")
    elif pref == "cmd":
        _add_cmd_candidate()
        if not candidates:
            raise FileNotFoundError("Windows `cmd.exe` not found in PATH.")
    elif pref == "bash":
        _add(shutil.which("bash"), lambda e: [e, "-lc", command], label="bash")
        if not candidates:
            raise FileNotFoundError("`bash` not found in PATH.")
    elif pref == "zsh":
        _add(shutil.which("zsh"), lambda e: [e, "-lc", command], label="zsh")
        if not candidates:
            raise FileNotFoundError("`zsh` not found in PATH.")
    else:
        _add(shutil.which("sh") or "/bin/sh", lambda e: [e, "-c", command], label="sh")

    if not candidates:
        raise FileNotFoundError(f"No usable shell found for preference '{shell_pref}'.")
    return candidates


def resolve_shell_argv(shell_pref: str, command: str) -> Tuple[List[str], str]:
    """Returns the top-priority `(argv, resolved_shell_name)` for the requested shell preference."""
    return resolve_shell_candidates(shell_pref, command)[0]
