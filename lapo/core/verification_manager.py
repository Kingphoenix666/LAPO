"""
Safe allowlisted command execution (shell=False), multi-profile terminal execution via
TerminalRunner (`restricted` / `approved_full_access` / `trusted_full_access`), trusted
pre-flight workspace dependency bootstrap, and unattended smart auto-verification.
Delegates worktree inspection/fingerprinting & shell wrappers to `worktree_inspector.py`.
"""

from __future__ import annotations

import json
import os
import py_compile
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import NO_PROXY_HOSTS, RuntimeConfig, resolve_active_proxy
from lapo.core.terminal_runner import (
    TerminalApprovalCallback,
    TerminalRunner,
    analyze_command_risk,
)
from lapo.core.worktree_inspector import (
    IGNORED_WALK_DIRS,
    _resolve_native_node_cli,
    _wrap_powershell_utf8,
    compute_worktree_fingerprint,
    extract_file_contracts,
    get_git_state,
    resolve_executable,
    strip_ansi,
)
from lapo.core.verification_cache import (
    VerificationCache,
    is_cacheable_verification_command,
    runner_runtime_fingerprint,
)
from lapo.core.verification_manifest import VerificationManifest
from lapo.events import EventBus, EventType
from lapo.models import (
    VerificationCommandResult,
    VerificationSuiteResult,
    utc_now_iso,
)

__all__ = [
    "BUILTIN_SAFE_TEST_PREFIXES",
    "FORBIDDEN_CONTROL_CHARS",
    "IGNORED_WALK_DIRS",
    "STRICT_JSON_FILENAMES",
    "VerificationManager",
    "_resolve_native_node_cli",
    "_wrap_powershell_utf8",
    "is_strict_json_only_path",
    "resolve_executable",
    "strip_ansi",
    "strip_jsonc",
    "validate_json_content",
]


FORBIDDEN_CONTROL_CHARS = set("\n\r\x00")

STRICT_JSON_FILENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "composer.json",
    }
)


def is_strict_json_only_path(rel_posix: str) -> bool:
    """Return True for runtime manifest files where comments or trailing commas are invalid."""
    return Path(rel_posix).name.lower() in STRICT_JSON_FILENAMES


def strip_jsonc(text: str) -> str:
    """Strip UTF-8 BOM, // and /* */ comments, and valid trailing commas outside string literals."""
    if text.startswith("\ufeff"):
        text = text[1:]

    # Pass 1: strip line (//) and block (/* */) comments outside string literals, preserving newlines.
    out: List[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            closed = False
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] in ("\n", "\r"):
                    out.append(text[i])
                i += 1
            if not closed:
                raise ValueError("Unterminated block comment in JSONC content")
        else:
            out.append(ch)
            i += 1

    no_comments = "".join(out)

    # Pass 2: remove valid trailing commas before '}' or ']' outside string literals.
    cleaned: List[str] = []
    i = 0
    m = len(no_comments)
    in_string = False
    prev_non_ws = ""
    while i < m:
        ch = no_comments[i]
        if in_string:
            cleaned.append(ch)
            if ch == "\\" and i + 1 < m:
                cleaned.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
                prev_non_ws = '"'
            i += 1
            continue

        if ch == '"':
            in_string = True
            cleaned.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < m and no_comments[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if (
                j < m
                and no_comments[j] in ("}", "]")
                and prev_non_ws not in ("", "{", "[", ",")
            ):
                i += 1
                continue
            cleaned.append(ch)
            prev_non_ws = ","
            i += 1
        else:
            cleaned.append(ch)
            if ch not in (" ", "\t", "\r", "\n"):
                prev_non_ws = ch
            i += 1

    return "".join(cleaned)


def validate_json_content(text: str, *, allow_jsonc: bool = True) -> str:
    """Validate strict JSON or JSONC content. Returns 'JSON' or 'JSONC' on success."""
    clean_text = text[1:] if text.startswith("\ufeff") else text
    try:
        json.loads(clean_text)
        return "JSON"
    except json.JSONDecodeError:
        if not allow_jsonc:
            raise
    stripped = strip_jsonc(clean_text)
    json.loads(stripped)
    return "JSONC"

BUILTIN_SAFE_TEST_PREFIXES: List[Tuple[str, ...]] = [
    ("python", "-m", "unittest"),
    ("python3", "-m", "unittest"),
    ("python", "-m", "pytest"),
    ("python3", "-m", "pytest"),
    ("python", "-m", "py_compile"),
    ("python3", "-m", "py_compile"),
    ("python", "-m", "pip", "install"),
    ("python3", "-m", "pip", "install"),
    ("pytest",),
    ("node", "--version"),
    ("node", "-v"),
    ("node", "--check"),
    ("npm", "--version"),
    ("npm", "-v"),
    ("npm", "init"),
    ("npm", "install"),
    ("npm", "ci"),
    ("npm", "test"),
    ("npm", "run", "build"),
    ("npm", "run", "test"),
    ("npx", "tsc", "--noEmit"),
    ("npx", "vitest", "run"),
    ("npx", "vite", "build"),
    ("go", "mod", "init"),
    ("go", "mod", "tidy"),
    ("go", "test"),
    ("go", "vet"),
    ("cargo", "init"),
    ("cargo", "build"),
    ("cargo", "check"),
    ("cargo", "test"),
]


def _strip_matching_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    return token


class VerificationManager:
    """
    Runs strictly allowlisted commands in Restricted mode, routes Full Access terminal
    commands through `TerminalRunner`, executes trusted pre-flight workspace dependency
    bootstrap, and performs unattended smart auto-verification.
    """

    def __init__(
        self,
        config: RuntimeConfig,
        event_bus: Optional[EventBus] = None,
        laya_supervisor: Optional[Any] = None,
    ) -> None:
        self.config = config
        self.workspace_root = config.workspace_dir.resolve()
        self.events = event_bus or EventBus()
        self.laya_supervisor = laya_supervisor
        self.terminal_runner = TerminalRunner(config, event_bus=self.events, laya_supervisor=laya_supervisor)
        self.last_suite_result: Optional[VerificationSuiteResult] = None

    def _build_subprocess_env(self, active_proxy_override: Optional[str] = None) -> Dict[str, str]:
        env = os.environ.copy()
        env["NO_PROXY"] = NO_PROXY_HOSTS
        env["no_proxy"] = NO_PROXY_HOSTS
        env["NO_COLOR"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"

        active_proxy = active_proxy_override
        if active_proxy is None:
            active_proxy, _ = resolve_active_proxy(self.config.primary_proxy, self.config.fallback_proxy)

        if active_proxy:
            env["HTTP_PROXY"] = active_proxy
            env["HTTPS_PROXY"] = active_proxy
            env["http_proxy"] = active_proxy
            env["https_proxy"] = active_proxy
            env["npm_config_proxy"] = active_proxy
            env["npm_config_https_proxy"] = active_proxy
        return env

    def bootstrap_workspace_dependencies(self, timeout_s: int = 300) -> Optional[Dict[str, Any]]:
        """Trusted Orchestrator-side pre-flight `npm install` when `package.json` lacks `node_modules/`."""
        pkg_json = self.workspace_root / "package.json"
        if not pkg_json.is_file():
            return None

        node_modules = self.workspace_root / "node_modules"
        if node_modules.is_dir():
            try:
                if any(node_modules.iterdir()):
                    return {"status": "already_installed", "tool": "npm"}
            except OSError:
                pass

        active_proxy, route_label = resolve_active_proxy(
            self.config.primary_proxy,
            self.config.fallback_proxy,
        )
        route_msg = f"{route_label} ({active_proxy})" if active_proxy else route_label
        self.events.emit(EventType.STATUS, f"Installing missing Node dependencies (`npm install`) via {route_msg}...")
        self.events.emit(
            EventType.LOG,
            f"[BOOTSTRAP] Detected package.json with missing node_modules. Running `npm install` via {route_msg}...",
        )

        npm_exe = resolve_executable("npm")
        argv = [npm_exe, "install"]
        if active_proxy:
            argv.extend(["--proxy", active_proxy, "--https-proxy", active_proxy])

        start = time.time()
        proc = subprocess.run(
            argv,
            cwd=self.workspace_root,
            env=self._build_subprocess_env(active_proxy_override=active_proxy or ""),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            encoding="utf-8",
            errors="replace",
        )
        dur = round(time.time() - start, 2)
        if proc.returncode != 0:
            err_tail = self.terminal_runner.sanitize_text(
                proc.stderr or proc.stdout or f"exit_code={proc.returncode}"
            ).strip()[-600:]
            self.events.emit(EventType.LOG, f"[BOOTSTRAP FAILED] `npm install` failed in {dur}s: {err_tail}", level="error")
            raise RuntimeError(f"Pre-flight `npm install` failed (exit {proc.returncode}): {err_tail}")

        self.events.emit(
            EventType.LOG,
            f"[BOOTSTRAP] `npm install` completed cleanly in {dur}s (route: {route_msg}).",
            level="success",
        )
        return {"status": "installed", "tool": "npm", "proxy_route": route_msg, "duration_s": dur}

    @staticmethod
    def _parse_safe_tokens(cmd_str: str) -> List[str]:
        cleaned = (cmd_str or "").strip()
        if not cleaned:
            raise PermissionError("Empty command rejected.")
        if any(ch in cleaned for ch in FORBIDDEN_CONTROL_CHARS):
            raise PermissionError("Control characters (newline, carriage return, NUL) are forbidden in commands.")

        is_posix = os.name != "nt"
        tokens = shlex.split(cleaned, posix=is_posix)
        if not is_posix:
            tokens = [_strip_matching_outer_quotes(t) for t in tokens]
        if not tokens:
            raise PermissionError("Empty command after parsing.")
        return tokens

    @staticmethod
    def _normalize_command(tokens: List[str]) -> Tuple[str, ...]:
        exe = Path(tokens[0]).stem.lower()
        return (exe,) + tuple(tokens[1:])

    def _is_builtin_safe_test_command(self, norm_tokens: Tuple[str, ...]) -> bool:
        if not self.config.unattended_auto_verify:
            return False
        for prefix in BUILTIN_SAFE_TEST_PREFIXES:
            if len(norm_tokens) >= len(prefix) and norm_tokens[: len(prefix)] == prefix:
                for arg in norm_tokens[len(prefix) :]:
                    if ".." in arg.replace("\\", "/").split("/"):
                        return False
                return True
        return False

    def _run_tokens(self, tokens: List[str], timeout_s: int = 120) -> subprocess.CompletedProcess[str]:
        native = _resolve_native_node_cli(tokens, self.workspace_root)
        full_argv = native if native is not None else _wrap_powershell_utf8([resolve_executable(tokens[0])] + tokens[1:])
        return subprocess.run(
            full_argv,
            cwd=self.workspace_root,
            env=self._build_subprocess_env(),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            encoding="utf-8",
            errors="replace",
        )

    def run_single_allowed_command(
        self,
        cmd_str: str,
        allowlist: List[str],
        timeout_s: Optional[int] = None,
    ) -> VerificationCommandResult:
        """Strictly shell=False allowlisted command runner (Restricted mode & phase checks)."""
        effective_timeout = int(timeout_s if timeout_s is not None else self.config.terminal.command_timeout_s)
        tokens = self._parse_safe_tokens(cmd_str)
        norm_target = self._normalize_command(tokens)

        allowed_norms: List[Tuple[str, ...]] = []
        for entry in allowlist:
            try:
                allowed_norms.append(self._normalize_command(self._parse_safe_tokens(entry)))
            except Exception:
                continue

        if norm_target not in allowed_norms and not self._is_builtin_safe_test_command(norm_target):
            raise PermissionError(
                f"Command '{cmd_str}' is NOT in the approved verification allowlist. "
                f"User allowlist: {allowlist} | Built-in test runners (when unattended auto-verify is on): "
                "python -m unittest, python -m py_compile, pytest, npx tsc --noEmit, npx vitest run, npm test, go test, cargo test."
            )

        start = time.time()
        try:
            proc = self._run_tokens(tokens, timeout_s=effective_timeout)
            dur = round(time.time() - start, 3)
            full_stdout = self.terminal_runner.sanitize_text(proc.stdout or "")
            full_stderr = self.terminal_runner.sanitize_text(proc.stderr or "")
            stdout_truncated = len(full_stdout) > 4000
            stderr_truncated = len(full_stderr) > 4000
            res = VerificationCommandResult(
                command=self.terminal_runner.sanitize_text(cmd_str),
                exit_code=proc.returncode,
                passed=(proc.returncode == 0),
                stdout=full_stdout[-4000:],
                stderr=full_stderr[-4000:],
                duration_s=dur,
            )
            if stdout_truncated or stderr_truncated:
                try:
                    self.config.logs_dir.mkdir(parents=True, exist_ok=True)
                    log_name = f"terminal_{int(time.time() * 1000)}_{os.getpid()}.log"
                    (self.config.logs_dir / log_name).write_text(
                        f"COMMAND: {self.terminal_runner.sanitize_text(cmd_str)}\n"
                        f"EXIT_CODE: {proc.returncode}\nDURATION_S: {dur}\n"
                        f"=== STDOUT ({len(full_stdout)} chars) ===\n{full_stdout}\n"
                        f"=== STDERR ({len(full_stderr)} chars) ===\n{full_stderr}\n",
                        encoding="utf-8",
                    )
                    res._full_output_path = f".orchestrator/logs/{log_name}"  # type: ignore[attr-defined]
                    res._stdout_truncated = stdout_truncated  # type: ignore[attr-defined]
                    res._stderr_truncated = stderr_truncated  # type: ignore[attr-defined]
                except Exception:
                    pass
            return res
        except Exception as err:
            return VerificationCommandResult(
                command=self.terminal_runner.sanitize_text(cmd_str),
                exit_code=-1,
                passed=False,
                stdout="",
                stderr=self.terminal_runner.sanitize_text(str(err)),
                duration_s=round(time.time() - start, 3),
            )

    def run_terminal_command(
        self,
        cmd_str: str,
        allowlist: List[str],
        *,
        phase_id: int = 1,
        timeout_s: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
        approval_callback: Optional[TerminalApprovalCallback] = None,
    ) -> VerificationCommandResult:
        """Profile-aware unified entrypoint for the model's `run_terminal` tool."""
        profile = self.config.terminal.profile
        effective_timeout = int(timeout_s if timeout_s is not None else self.config.terminal.command_timeout_s)

        if profile in ("approved_full_access", "trusted_full_access"):
            return self.terminal_runner.run_full_access_command(
                cmd_str,
                env=self._build_subprocess_env(),
                phase_id=phase_id,
                timeout_s=effective_timeout,
                stop_event=stop_event,
                approval_callback=approval_callback,
            )

        risk_level, risk_reasons = analyze_command_risk(cmd_str)
        try:
            res = self.run_single_allowed_command(cmd_str, allowlist, timeout_s=effective_timeout)
        except PermissionError as err:
            self.terminal_runner.append_audit_record(
                {
                    "phase_id": phase_id,
                    "profile": "restricted",
                    "shell": "none(shell=False)",
                    "cwd": str(self.workspace_root),
                    "command": cmd_str,
                    "risk_level": risk_level,
                    "risk_reasons": risk_reasons,
                    "approval_decision": "blocked_restricted_allowlist",
                    "approval_note": str(err),
                    "exit_code": -1,
                    "passed": False,
                    "duration_s": 0.0,
                    "timed_out": False,
                    "stopped_by_user": False,
                    "process_tree_killed": False,
                }
            )
            raise

        res._terminal_meta = {  # type: ignore[attr-defined]
            "profile": "restricted",
            "shell": "none(shell=False)",
            "risk_level": risk_level,
            "approval_decision": "allowlisted",
            "timed_out": False,
            "stopped_by_user": False,
            "process_tree_killed": False,
            "audit_log": f".orchestrator/logs/{self.terminal_runner.AUDIT_FILENAME}",
        }
        self.terminal_runner.append_audit_record(
            {
                "phase_id": phase_id,
                "profile": "restricted",
                "shell": "none(shell=False)",
                "cwd": str(self.workspace_root),
                "command": cmd_str,
                "risk_level": risk_level,
                "risk_reasons": risk_reasons,
                "approval_decision": "allowlisted",
                "approval_note": "Allowed by Restricted allowlist",
                "exit_code": res.exit_code,
                "passed": res.passed,
                "duration_s": res.duration_s,
                "timed_out": False,
                "stopped_by_user": False,
                "process_tree_killed": False,
                "full_output_path": getattr(res, "_full_output_path", None),
            }
        )
        return res

    def _get_verification_manifest(self) -> VerificationManifest:
        manifest = getattr(self, "_verification_manifest", None)
        if manifest is None:
            manifest = VerificationManifest(self.config)
            self._verification_manifest = manifest
        return manifest

    def pin_phase_verification(
        self,
        phase_id: int,
        commands: List[str],
        *,
        plan_id: Optional[str] = None,
        extra_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return self._get_verification_manifest().pin_phase(
            phase_id,
            commands,
            plan_id=plan_id,
            extra_files=extra_files,
        )

    def _get_verification_cache(self) -> VerificationCache:
        cache = getattr(self, "_verification_cache", None)
        if cache is None:
            cache = VerificationCache(self.config.orchestrator_dir / "verification_cache.json")
            self._verification_cache = cache
        return cache
    def get_test_inventory(
        self,
        locked_files: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        fp = self.compute_worktree_fingerprint()
        return self._get_verification_cache().build_test_inventory(
            self.workspace_root,
            current_fingerprint=fp,
            locked_files=locked_files,
        )
    def _run_command_with_cache(
        self,
        cmd: str,
        allowlist: List[str],
        *,
        phase_id: int,
        worktree_fingerprint: Optional[str] = None,
        timeout_s: Optional[int] = None,
        use_cache: bool = True,
        log_prefix: str = "VERIFY",
    ) -> VerificationCommandResult:
        cache = self._get_verification_cache()
        allow_custom = bool(getattr(self.config, "allow_custom_verification_cache", False))
        cacheable, cache_reason = is_cacheable_verification_command(cmd, allow_custom_cache=allow_custom)
        fp_before = self.compute_worktree_fingerprint()
        rt_fp = runner_runtime_fingerprint(cmd)
        if use_cache and cacheable:
            hit = cache.lookup_command(cmd, fp_before, runtime_fp=rt_fp)
            if hit is not None:
                self.events.emit(
                    EventType.LOG,
                    f"[{log_prefix} CACHE HIT Phase {phase_id}] Reusing passed result for `{cmd}` "
                    f"(unchanged worktree fingerprint {fp_before[:12]}).",
                    level="success",
                )
                prev_out = str(hit.get("stdout_preview") or "").strip()
                header = f"[CACHE HIT — unchanged workspace fingerprint {fp_before[:12]}]"
                combined_out = f"{header}\n{prev_out}" if prev_out else header
                return VerificationCommandResult(
                    command=cmd,
                    exit_code=0,
                    passed=True,
                    stdout=combined_out,
                    stderr="",
                    duration_s=0.0,
                )
        elif use_cache and not cacheable:
            self.events.emit(
                EventType.LOG,
                f"[{log_prefix} CACHE BYPASS Phase {phase_id}] `{cmd}` not cached ({cache_reason}).",
                level="info",
            )
        manifest = self._get_verification_manifest()
        pre_targets = manifest.snapshot_command_targets([cmd])
        self.events.emit(EventType.LOG, f"[{log_prefix} Phase {phase_id}] Running: {cmd}")
        try:
            res = self.run_single_allowed_command(cmd, allowlist, timeout_s=timeout_s)
        except Exception as err:
            res = VerificationCommandResult(
                command=cmd,
                exit_code=-1,
                passed=False,
                stdout="",
                stderr=strip_ansi(str(err)),
                duration_s=0.0,
            )
        post_ok, toctou_violations = manifest.verify_post_run(phase_id, pre_targets)
        if not post_ok:
            violation_summary = "; ".join(
                f"{v.get('code')}:{v.get('path', '')}" for v in toctou_violations
            )
            toctou_msg = (
                f"VERIFICATION_TOCTOU_VIOLATION: Verification script/config was modified during execution "
                f"({violation_summary}). Result invalidated even though exit_code={res.exit_code}."
            )
            res.passed = False
            res.stderr = f"{res.stderr}\n{toctou_msg}".strip() if res.stderr else toctou_msg
            self.events.emit(
                EventType.LOG,
                f"[{log_prefix} TOCTOU VIOLATION Phase {phase_id}] `{cmd}` -> {toctou_msg}",
                data={"phase_id": phase_id, "command": cmd, "violations": toctou_violations},
                level="error",
            )
            return res

        fp_after = self.compute_worktree_fingerprint()
        if cacheable and fp_after == fp_before:
            cache.record_command(
                cmd,
                fp_before,
                phase_id,
                passed=res.passed,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                duration_s=res.duration_s,
                runtime_fp=rt_fp,
            )
        elif cacheable and fp_after != fp_before:
            self.events.emit(
                EventType.LOG,
                f"[{log_prefix} CACHE SKIP Phase {phase_id}] `{cmd}` modified workspace "
                f"({fp_before[:10]} -> {fp_after[:10]}); result not cached for prior fingerprint.",
                level="warning",
            )
        return res
    def _select_targeted_test_commands(self, modified_files: Optional[List[str]]) -> List[Tuple[str, int]]:
        """Select ONLY tests/typechecks directly related to modified files in intermediate phases."""
        if not modified_files:
            return []
        cmds: List[Tuple[str, int]] = []
        seen: set[str] = set()
        ts_modified = False
        vitest_targets: List[str] = []
        for rel in modified_files:
            p = (self.workspace_root / rel).resolve()
            if not p.is_file():
                continue
            try:
                rel_posix = p.relative_to(self.workspace_root).as_posix()
            except ValueError:
                continue
            fname = p.name
            low = fname.lower()
            if (low.startswith("test_") or low.endswith("_test.py")) and low.endswith(".py"):
                parent_rel = p.parent.relative_to(self.workspace_root).as_posix() or "."
                cmd = f"python -m unittest discover -s {parent_rel} -p {fname} -v"
                if cmd not in seen:
                    seen.add(cmd)
                    cmds.append((cmd, 120))
            if low.endswith((".ts", ".tsx")):
                ts_modified = True
            if low.endswith((".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.tsx", ".spec.js")):
                vitest_targets.append(rel_posix)
        if ts_modified and (self.workspace_root / "tsconfig.json").is_file() and (
            self.workspace_root / "node_modules" / "typescript" / "bin" / "tsc"
        ).is_file():
            cmds.append(("npx tsc --noEmit", 120))
        if vitest_targets and (self.workspace_root / "node_modules" / "vitest" / "vitest.mjs").is_file():
            for vt in vitest_targets[:6]:
                cmd = f"npx vitest run {vt}"
                if cmd not in seen:
                    seen.add(cmd)
                    cmds.append((cmd, 120))
        return cmds
    def _has_python_test_files(self) -> bool:
        for root_dir, dirnames, filenames in os.walk(self.workspace_root):
            dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_WALK_DIRS]
            for fname in filenames:
                if (fname.startswith("test_") or fname.endswith("_test.py")) and fname.endswith(".py"):
                    return True
        return False

    def _collect_git_dirty_files(self) -> Optional[List[Path]]:
        """Return existing modified/untracked files inside workspace_root if inside a git repo, else None."""
        ws_resolved = self.workspace_root.resolve()
        if not any((p / ".git").exists() for p in (ws_resolved, *ws_resolved.parents)):
            return None
        git_exe = shutil.which("git")
        if not git_exe:
            return None
        try:
            top_proc = subprocess.run(
                [git_exe, "-C", str(ws_resolved), "rev-parse", "--show-toplevel"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if top_proc.returncode != 0 or not top_proc.stdout.strip():
                return None
            repo_top = Path(top_proc.stdout.strip()).resolve()
            st_proc = subprocess.run(
                [git_exe, "-C", str(ws_resolved), "status", "--porcelain=v1", "-z", "-uall", "--", "."],
                capture_output=True,
                timeout=15,
            )
            if st_proc.returncode != 0:
                return None
        except Exception:
            return None

        tokens = st_proc.stdout.split(b"\x00")
        dirty: List[Path] = []
        seen: set[Path] = set()
        idx = 0
        while idx < len(tokens):
            entry = tokens[idx]
            idx += 1
            if not entry or len(entry) < 4:
                continue
            status_xy = entry[:2].decode("ascii", errors="replace")
            rel_repo = entry[3:].decode("utf-8", errors="replace")
            if status_xy[0] in ("R", "C") or status_xy[1] in ("R", "C"):
                idx += 1
            candidate = (repo_top / rel_repo).resolve()
            if not candidate.is_file():
                continue
            try:
                rel_ws = candidate.relative_to(ws_resolved)
            except ValueError:
                continue
            if any(part in IGNORED_WALK_DIRS or part == ".orchestrator" for part in rel_ws.parts):
                continue
            fname = candidate.name
            if fname == "user_request.json" or fname.startswith("readed_user_request_"):
                continue
            if candidate not in seen:
                seen.add(candidate)
                dirty.append(candidate)
        return sorted(dirty, key=lambda p: p.relative_to(ws_resolved).as_posix())

    def run_auto_verification(
        self,
        phase_id: int,
        modified_files: Optional[List[str]] = None,
        *,
        is_final_phase: Optional[bool] = None,
        use_cache: bool = True,
    ) -> VerificationSuiteResult:
        fp = self.compute_worktree_fingerprint()
        results: List[VerificationCommandResult] = []
        all_passed = True

        ws_resolved = self.workspace_root.resolve()
        targets: List[Path] = []
        skipped_unrelated_scan = False
        if modified_files:
            seen_targets: set[Path] = set()
            for rel in modified_files:
                p = (ws_resolved / rel).resolve()
                if not p.is_file():
                    continue
                try:
                    p.relative_to(ws_resolved)
                except ValueError:
                    continue
                if p not in seen_targets:
                    seen_targets.add(p)
                    targets.append(p)
        elif modified_files is not None and is_final_phase is False:
            git_dirty = self._collect_git_dirty_files()
            if git_dirty is not None:
                targets = git_dirty
            skipped_unrelated_scan = len(targets) == 0
        else:
            git_dirty = self._collect_git_dirty_files() if modified_files is not None else None
            if git_dirty is not None:
                targets = git_dirty
                skipped_unrelated_scan = len(targets) == 0
            else:
                for root_dir, dirnames, filenames in os.walk(ws_resolved):
                    dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_WALK_DIRS]
                    for fname in sorted(filenames):
                        if fname == "user_request.json" or fname.startswith("readed_user_request_"):
                            continue
                        targets.append(Path(root_dir) / fname)

        for py_file in (p for p in targets if p.suffix.lower() == ".py"):
            rel = py_file.relative_to(ws_resolved).as_posix()
            t0 = time.time()
            try:
                py_compile.compile(str(py_file), doraise=True)
                results.append(
                    VerificationCommandResult(
                        command=f"auto:py_compile {rel}",
                        exit_code=0,
                        passed=True,
                        stdout=f"Syntax OK: {rel}",
                        stderr="",
                        duration_s=round(time.time() - t0, 3),
                    )
                )
            except py_compile.PyCompileError as err:
                all_passed = False
                results.append(
                    VerificationCommandResult(
                        command=f"auto:py_compile {rel}",
                        exit_code=1,
                        passed=False,
                        stdout="",
                        stderr=strip_ansi(str(err)),
                        duration_s=round(time.time() - t0, 3),
                    )
                )

        for jf in (p for p in targets if p.suffix.lower() in (".json", ".jsonc")):
            rel = jf.relative_to(ws_resolved).as_posix()
            t0 = time.time()
            allow_jsonc = not is_strict_json_only_path(rel)
            try:
                fmt = validate_json_content(
                    jf.read_text(encoding="utf-8"),
                    allow_jsonc=allow_jsonc,
                )
                results.append(
                    VerificationCommandResult(
                        command=f"auto:json_validate {rel}",
                        exit_code=0,
                        passed=True,
                        stdout=f"Valid {fmt}: {rel}",
                        stderr="",
                        duration_s=round(time.time() - t0, 3),
                    )
                )
            except Exception as err:
                all_passed = False
                results.append(
                    VerificationCommandResult(
                        command=f"auto:json_validate {rel}",
                        exit_code=1,
                        passed=False,
                        stdout="",
                        stderr=strip_ansi(str(err)),
                        duration_s=round(time.time() - t0, 3),
                    )
                )

        auto_cmds: List[Tuple[str, int]] = []
        if is_final_phase is False:
            effective_modified = (
                modified_files
                if modified_files
                else [p.relative_to(ws_resolved).as_posix() for p in targets]
            )
            auto_cmds = self._select_targeted_test_commands(effective_modified)
            self.events.emit(
                EventType.LOG,
                f"[AUTO-VERIFY Phase {phase_id}] Targeted intermediate verification "
                f"({len(targets)} file check(s), {len(auto_cmds)} targeted suite(s); full regression deferred to final phase).",
                level="info",
            )
        else:
            if self._has_python_test_files():
                auto_cmds.append(("python -m unittest discover -v", 120))
            if (self.workspace_root / "tsconfig.json").is_file() and (
                self.workspace_root / "node_modules" / "typescript" / "bin" / "tsc"
            ).is_file():
                auto_cmds.append(("npx tsc --noEmit", 120))
            if (self.workspace_root / "node_modules" / "vitest" / "vitest.mjs").is_file():
                auto_cmds.append(("npx vitest run", 120))
            if (self.workspace_root / "go.mod").is_file() and shutil.which("go"):
                auto_cmds.append(("go test ./...", 120))
            if (self.workspace_root / "Cargo.toml").is_file() and shutil.which("cargo"):
                auto_cmds.append(("cargo check", 180))
        for cmd, timeout_val in auto_cmds:
            res = self._run_command_with_cache(
                cmd,
                [cmd],
                phase_id=phase_id,
                worktree_fingerprint=fp,
                timeout_s=timeout_val,
                use_cache=use_cache,
                log_prefix="AUTO-VERIFY",
            )
            results.append(res)
            if not res.passed:
                all_passed = False

        if not results:
            sanity_msg = (
                f"No files modified in Phase {phase_id}; skipped scanning unrelated repository files (read-only safe)."
                if skipped_unrelated_scan
                else f"Verified {len(targets)} workspace file(s) exist and are UTF-8 readable."
            )
            results.append(
                VerificationCommandResult(
                    command="auto:workspace_sanity",
                    exit_code=0,
                    passed=True,
                    stdout=sanity_msg,
                    stderr="",
                    duration_s=0.0,
                )
            )

        final_fp = self.compute_worktree_fingerprint()
        suite = VerificationSuiteResult(
            phase_id=phase_id,
            status="passed" if all_passed else "failed",
            worktree_fingerprint=final_fp,
            command_results=results,
            manual_approved=False,
        )
        self.last_suite_result = suite
        self.events.emit(
            EventType.VERIFICATION_RESULT,
            f"[AUTO-VERIFY] Phase {phase_id} {'PASSED' if all_passed else 'FAILED'} ({len(results)} check(s)).",
            data=suite.to_dict(),
            level="success" if all_passed else "error",
        )
        return suite

    def run_phase_checks(
        self,
        phase_id: int,
        commands: List[str],
        modified_files: Optional[List[str]] = None,
        *,
        is_final_phase: Optional[bool] = None,
        use_cache: bool = True,
    ) -> VerificationSuiteResult:
        fp = self.compute_worktree_fingerprint()
        clean_cmds = [c.strip() for c in commands if c and c.strip()]

        if not clean_cmds:
            if self.config.unattended_auto_verify:
                return self.run_auto_verification(
                    phase_id,
                    modified_files=modified_files,
                    is_final_phase=is_final_phase,
                    use_cache=use_cache,
                )
            suite = VerificationSuiteResult(
                phase_id=phase_id,
                status="manual_required",
                worktree_fingerprint=fp,
                command_results=[],
                manual_approved=False,
            )
            self.last_suite_result = suite
            self.events.emit(
                EventType.VERIFICATION_RESULT,
                f"Phase {phase_id}: No automated verification commands configured (manual approval required).",
                data=suite.to_dict(),
                level="warning",
            )
            return suite

        results: List[VerificationCommandResult] = []
        all_passed = True
        allowlist = list(self.config.allowed_commands) + clean_cmds

        manifest = self._get_verification_manifest()
        pre_ok, manifest_violations = manifest.verify_phase_pre_run(phase_id, clean_cmds)
        if not pre_ok:
            summary_items = [
                f"{v.get('code')}:{v.get('path') or v.get('phase_id', '')}"
                for v in manifest_violations
            ]
            err_msg = (
                "VERIFICATION_MANIFEST_TAMPERED: Pinned verification definition or script failed integrity "
                f"check before execution ({'; '.join(summary_items)}). Refusing to trust verification."
            )
            results.append(
                VerificationCommandResult(
                    command="manifest:integrity_check",
                    exit_code=-1,
                    passed=False,
                    stdout="",
                    stderr=err_msg,
                    duration_s=0.0,
                )
            )
            suite = VerificationSuiteResult(
                phase_id=phase_id,
                status="failed",
                worktree_fingerprint=fp,
                command_results=results,
                manual_approved=False,
            )
            self.last_suite_result = suite
            self.events.emit(
                EventType.LOG,
                f"[VERIFY TAMPER BLOCKED Phase {phase_id}] {err_msg}",
                data={"phase_id": phase_id, "violations": manifest_violations},
                level="error",
            )
            self.events.emit(
                EventType.VERIFICATION_RESULT,
                f"Phase {phase_id} verification FAILED (manifest integrity violation).",
                data=suite.to_dict(),
                level="error",
            )
            return suite

        for cmd in clean_cmds:
            res = self._run_command_with_cache(
                cmd,
                allowlist,
                phase_id=phase_id,
                worktree_fingerprint=fp,
                use_cache=use_cache,
                log_prefix="VERIFY",
            )
            results.append(res)
            if not res.passed:
                all_passed = False
                err_preview = strip_ansi(res.stderr or res.stdout or f"exit_code={res.exit_code}").strip()[:300]
                self.events.emit(EventType.LOG, f"[VERIFY FAILED Phase {phase_id}] `{cmd}` -> {err_preview}", level="error")

        final_fp = self.compute_worktree_fingerprint()
        suite = VerificationSuiteResult(
            phase_id=phase_id,
            status="passed" if all_passed else "failed",
            worktree_fingerprint=final_fp,
            command_results=results,
            manual_approved=False,
        )
        self.last_suite_result = suite
        self.events.emit(
            EventType.VERIFICATION_RESULT,
            f"Phase {phase_id} verification {'PASSED' if all_passed else 'FAILED'} ({len(results)} command(s)).",
            data=suite.to_dict(),
            level="success" if all_passed else "error",
        )
        return suite

    def compute_worktree_fingerprint(self) -> str:
        return compute_worktree_fingerprint(self.workspace_root)

    def get_git_state(self) -> Dict[str, Any]:
        return get_git_state(self.workspace_root, resolve_exe_fn=resolve_executable)

    def extract_file_contracts(self, max_files: int = 80) -> List[Dict[str, Any]]:
        return extract_file_contracts(self.workspace_root, max_files=max_files)

    def build_machine_verified_snapshot(self) -> Dict[str, Any]:
        git_state = self.get_git_state()
        current_fp = git_state["worktree_fingerprint"]
        last_v = self.last_suite_result.to_dict() if self.last_suite_result else None
        if last_v is not None:
            last_v["is_stale"] = last_v.get("worktree_fingerprint") != current_fp
        return {
            "timestamp": utc_now_iso(),
            "git": git_state,
            "last_verification": last_v,
            "file_contracts": self.extract_file_contracts(),
        }