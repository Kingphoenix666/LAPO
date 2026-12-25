"""
Worktree fingerprinting, Git inspection, file contract extraction, executable resolution,
and PowerShell UTF-8 command wrapping helpers shared by `VerificationManager`.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-Z\\-_]")

IGNORED_WALK_DIRS = {
    ".git",
    ".orchestrator",
    "backup",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
}

_CONTRACT_PATTERNS: Dict[str, re.Pattern[str]] = {
    ".py": re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z0-9_]+[^\n:]*)", re.MULTILINE),
    ".ts": re.compile(
        r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|interface|type|class|const|enum)\s+([A-Za-z0-9_]+[^\n\{;]*)",
        re.MULTILINE,
    ),
    ".tsx": re.compile(
        r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|interface|type|class|const|enum)\s+([A-Za-z0-9_]+[^\n\{;]*)",
        re.MULTILINE,
    ),
    ".js": re.compile(
        r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const)\s+([A-Za-z0-9_]+[^\n\{;]*)",
        re.MULTILINE,
    ),
    ".go": re.compile(r"^(?:func|type)\s+([A-Z][A-Za-z0-9_]*[^\n\{]*)", re.MULTILINE),
    ".rs": re.compile(
        r"^\s*pub\s+(?:async\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z0-9_]+[^\n\{;]*)",
        re.MULTILINE,
    ),
}

_PS_UTF8_PREAMBLE = (
    "$__lapoUtf8 = New-Object System.Text.UTF8Encoding $false; "
    "try { [Console]::InputEncoding = $__lapoUtf8 } catch {}; "
    "try { [Console]::OutputEncoding = $__lapoUtf8 } catch {}; "
    "$OutputEncoding = $__lapoUtf8; "
    "$PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'; "
    "$PSDefaultParameterValues['Set-Content:Encoding'] = 'utf8'; "
)
_PS_TWO_ARG_FLAGS = {
    "-executionpolicy",
    "-ep",
    "-windowstyle",
    "-w",
    "-inputformat",
    "-if",
    "-outputformat",
    "-of",
    "-workingdirectory",
    "-wd",
}


def strip_ansi(text: str) -> str:
    """Remove ANSI terminal color/cursor escape codes from subprocess output."""
    return _ANSI_ESCAPE_RE.sub("", text or "")


def resolve_executable(bin_name: str) -> str:
    stem = Path(bin_name).stem.lower()
    if stem in ("python", "python3"):
        return sys.executable
    found = shutil.which(bin_name)
    if not found and os.name == "nt":
        found = shutil.which(f"{bin_name}.exe") or shutil.which(f"{bin_name}.cmd")
    if not found:
        raise FileNotFoundError(f"Executable '{bin_name}' not found in PATH.")
    return found


def _resolve_native_node_cli(argv: List[str], cwd: Path) -> Optional[List[str]]:
    if len(argv) >= 2 and Path(argv[0]).stem.lower() == "npx":
        tool = argv[1]
        rest = argv[2:]
        local_bins = {
            "tsc": cwd / "node_modules" / "typescript" / "bin" / "tsc",
            "vitest": cwd / "node_modules" / "vitest" / "vitest.mjs",
            "vite": cwd / "node_modules" / "vite" / "bin" / "vite.js",
        }
        if tool in local_bins and local_bins[tool].is_file():
            return [resolve_executable("node"), str(local_bins[tool])] + rest
    return None


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _wrap_powershell_utf8(full_argv: List[str]) -> List[str]:
    """Ensure PowerShell/pwsh commands default to UTF-8 (no BOM) without altering allowlist parsing."""
    if not full_argv or Path(full_argv[0]).stem.lower() not in ("powershell", "pwsh"):
        return full_argv
    i = 1
    while i < len(full_argv):
        tok = full_argv[i].lower()
        if tok in _PS_TWO_ARG_FLAGS:
            i += 2
            continue
        if tok in ("-command", "-c") and i + 1 < len(full_argv):
            body = " ".join(full_argv[i + 1 :])
            return full_argv[:i] + ["-Command", _PS_UTF8_PREAMBLE + body]
        if tok in ("-file", "-f") and i + 1 < len(full_argv):
            script_path = full_argv[i + 1]
            script_args = full_argv[i + 2 :]
            if "/" not in script_path and "\\" not in script_path and not Path(script_path).is_absolute():
                script_path = ".\\" + script_path
            quoted_args = "".join(" " + _ps_single_quote(a) for a in script_args)
            ps_cmd = (
                f"{_PS_UTF8_PREAMBLE}$global:LASTEXITCODE = 0; "
                f"& {_ps_single_quote(script_path)}{quoted_args}; "
                "$__lapoOk = $?; "
                "if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE } "
                "elseif (-not $__lapoOk) { exit 1 } "
                "else { exit 0 }"
            )
            return full_argv[:i] + ["-Command", ps_cmd]
        i += 1
    return full_argv


_STREAM_CHUNK_SIZE = 65536


def _sha256_file_streaming(path: Path) -> str:
    """Compute SHA-256 digest using bounded chunked disk reads (never buffers whole file in RAM)."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_STREAM_CHUNK_SIZE), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def snapshot_workspace_files(workspace_root: Path) -> Dict[str, str]:
    """Return a mapping of relative POSIX file path -> sha256 hex digest for all tracked workspace files."""
    snap: Dict[str, str] = {}
    workspace_root = Path(workspace_root).resolve()
    if not workspace_root.is_dir():
        return snap
    for root_dir, dirnames, filenames in os.walk(workspace_root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_WALK_DIRS]
        for fname in sorted(filenames):
            if (
                fname.endswith(".tmp")
                or fname == "user_request.json"
                or fname.startswith("readed_user_request_")
            ):
                continue
            p = Path(root_dir) / fname
            if p.is_symlink():
                continue
            try:
                resolved = p.resolve()
                rel = resolved.relative_to(workspace_root).as_posix()
                snap[rel] = _sha256_file_streaming(resolved)
            except Exception:
                continue
    return snap


def diff_workspace_snapshots(
    before: Dict[str, str],
    after: Dict[str, str],
) -> Dict[str, List[str]]:
    """Return created, modified, and deleted relative POSIX paths between two workspace snapshots."""
    before_keys = set(before.keys())
    after_keys = set(after.keys())
    created = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    modified = sorted(k for k in (before_keys & after_keys) if before[k] != after[k])
    return {"created": created, "modified": modified, "deleted": deleted}


def compute_worktree_fingerprint(workspace_root: Path) -> str:
    hasher = hashlib.sha256()
    workspace_root = Path(workspace_root).resolve()
    collected: List[Path] = []

    if workspace_root.is_dir():
        for root_dir, dirnames, filenames in os.walk(workspace_root):
            dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_WALK_DIRS]
            for fname in sorted(filenames):
                if (
                    fname.endswith(".tmp")
                    or fname == "user_request.json"
                    or fname.startswith("readed_user_request_")
                ):
                    continue
                p = Path(root_dir) / fname
                if p.is_symlink():
                    continue
                collected.append(p)

    for p in sorted(collected):
        try:
            resolved = p.resolve()
            rel = resolved.relative_to(workspace_root).as_posix()
            hasher.update(rel.encode("utf-8"))
            hasher.update(b"\0")
            with resolved.open("rb") as fh:
                for chunk in iter(lambda: fh.read(_STREAM_CHUNK_SIZE), b""):
                    hasher.update(chunk)
            hasher.update(b"\0")
        except Exception:
            continue

    return f"sha256:{hasher.hexdigest()}"


def get_git_state(
    workspace_root: Path,
    *,
    resolve_exe_fn: Callable[[str], str] = resolve_executable,
) -> Dict[str, Any]:
    fp = compute_worktree_fingerprint(workspace_root)
    info: Dict[str, Any] = {
        "is_git_repo": False,
        "head_commit": "none",
        "branch": "none",
        "staged_files": [],
        "unstaged_files": [],
        "untracked_files": [],
        "worktree_fingerprint": fp,
    }

    if not (workspace_root / ".git").exists():
        return info

    try:
        git_exe = resolve_exe_fn("git")
        info["is_git_repo"] = True

        head_proc = subprocess.run(
            [git_exe, "rev-parse", "--short", "HEAD"],
            cwd=workspace_root,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if head_proc.returncode == 0 and head_proc.stdout.strip():
            info["head_commit"] = head_proc.stdout.strip()

        br_proc = subprocess.run(
            [git_exe, "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=workspace_root,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if br_proc.returncode == 0 and br_proc.stdout.strip():
            info["branch"] = br_proc.stdout.strip()

        st_proc = subprocess.run(
            [git_exe, "status", "--porcelain=v1", "-z"],
            cwd=workspace_root,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )
        if st_proc.returncode == 0 and st_proc.stdout:
            entries = st_proc.stdout.decode("utf-8", errors="replace").split("\0")
            for entry in entries:
                if len(entry) < 4:
                    continue
                xy, fpath = entry[:2], entry[3:]
                if fpath.startswith(".orchestrator/") or fpath == "user_request.json":
                    continue
                if xy == "??":
                    info["untracked_files"].append(fpath)
                else:
                    if xy[0] in ("M", "A", "R", "C"):
                        info["staged_files"].append(fpath)
                    if xy[1] == "M":
                        info["unstaged_files"].append(fpath)
    except Exception:
        pass

    return info


def extract_file_contracts(workspace_root: Path, max_files: int = 80) -> List[Dict[str, Any]]:
    contracts: List[Dict[str, Any]] = []
    if not workspace_root.is_dir():
        return contracts

    for root_dir, dirnames, filenames in os.walk(workspace_root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_WALK_DIRS]
        for fname in sorted(filenames):
            if (
                fname.endswith(".tmp")
                or fname == "user_request.json"
                or fname.startswith("readed_user_request_")
            ):
                continue
            fpath = Path(root_dir) / fname
            try:
                raw = fpath.read_bytes()
                rel = fpath.resolve().relative_to(workspace_root).as_posix()
                f_hash = hashlib.sha256(raw).hexdigest()[:16]
                pattern = _CONTRACT_PATTERNS.get(fpath.suffix.lower())
                symbols: List[str] = []
                if pattern and len(raw) <= 512 * 1024:
                    text = raw.decode("utf-8", errors="ignore")
                    symbols = [m.group(0).strip()[:120] for m in pattern.finditer(text)][:25]
                contracts.append({"path": rel, "sha256": f_hash, "size": len(raw), "symbols": symbols})
                if len(contracts) >= max_files:
                    return contracts
            except Exception:
                continue

    return contracts