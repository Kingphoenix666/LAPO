"""
Verification Run Manifest & TOCTOU Integrity Guard for LAPO v1.6.5 (Stage 3).

Pins phase verification command definitions and workspace-resident verification scripts/configs
using streaming SHA-256 digests so that:
1. Pre-run tampering with pinned verification commands or scripts fails closed BEFORE execution.
2. Mid-run TOCTOU mutations (a verification command modifying its own script, config, or pinned
   verification files during execution) invalidate the verification result EVEN IF exit_code == 0.
"""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.config import RuntimeConfig
from lapo.models import (
    atomic_write_json,
    read_json_safe,
    sha256_bytes,
    sha256_file,
    utc_now_iso,
)

VERIFICATION_MANIFEST_FILENAME = "verification_manifest.json"
VERIFICATION_MANIFEST_SCHEMA_VERSION = 1

_SCRIPT_AND_CONFIG_EXTENSIONS = frozenset(
    {
        ".py",
        ".ps1",
        ".sh",
        ".bash",
        ".bat",
        ".cmd",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".jsonc",
        ".toml",
        ".ini",
        ".cfg",
        ".yaml",
        ".yml",
    }
)


def _strip_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    return token


def _canonical_commands_digest(commands: List[str]) -> str:
    normalized = [c.strip() for c in commands if c and c.strip()]
    raw = json.dumps(normalized, ensure_ascii=False).encode("utf-8")
    return sha256_bytes(raw)


def _safe_resolve_workspace_file(workspace_root: Path, raw_token: str) -> Optional[Tuple[str, Path]]:
    """
    Resolve a command token to an existing non-symlink file strictly inside `workspace_root`.
    Returns `(rel_posix, resolved_path)` or `None` if not a workspace file.
    """
    tok = (raw_token or "").strip()
    if not tok or "\x00" in tok or tok.startswith("-"):
        return None
    # Handle `--flag=path` or `key=path` forms
    if "=" in tok and not (len(tok) >= 2 and tok[1] == ":"):
        _, rhs = tok.split("=", 1)
        tok = rhs.strip()
        if not tok:
            return None
    # Strip pytest nodeid suffix (`tests/test_a.py::test_fn`)
    if "::" in tok:
        tok = tok.split("::", 1)[0].strip()
        if not tok:
            return None

    ws_root = Path(workspace_root).resolve()
    try:
        cand = Path(tok)
        full = cand if cand.is_absolute() else (ws_root / cand)
        if full.is_symlink():
            return None
        resolved = full.resolve()
        rel = resolved.relative_to(ws_root)
    except Exception:
        return None

    if not resolved.is_file():
        return None
    rel_posix = rel.as_posix()
    if rel_posix.startswith(".orchestrator/") or rel_posix == ".orchestrator":
        return None
    return rel_posix, resolved


def extract_command_target_files(command: str, workspace_root: Path) -> List[Tuple[str, Path]]:
    """
    Extract workspace-resident verification scripts, test files, and runner config files
    referenced by `command`.
    """
    ws_root = Path(workspace_root).resolve()
    cleaned = (command or "").strip()
    if not cleaned:
        return []

    is_posix = os.name != "nt"
    try:
        tokens = shlex.split(cleaned, posix=is_posix)
    except ValueError:
        tokens = cleaned.split()
    if not is_posix:
        tokens = [_strip_outer_quotes(t) for t in tokens]
    if not tokens:
        return []

    found: Dict[str, Path] = {}

    def _add_if_exists(rel_or_token: str) -> None:
        res = _safe_resolve_workspace_file(ws_root, rel_or_token)
        if res is not None:
            rel_posix, resolved = res
            found[rel_posix] = resolved

    head = Path(tokens[0]).stem.lower()
    lower_tokens = [t.lower() for t in tokens]

    # Inspect all tokens (including executable if it is a local workspace script)
    for idx, tok in enumerate(tokens):
        if idx == 0 and "/" not in tok and "\\" not in tok:
            # Bare system executable name like `python`, `pytest`, `npm`
            continue
        res = _safe_resolve_workspace_file(ws_root, tok)
        if res is not None:
            rel_posix, resolved = res
            if resolved.suffix.lower() in _SCRIPT_AND_CONFIG_EXTENSIONS or idx > 0:
                found[rel_posix] = resolved

    # Runner-specific implicit configuration manifests
    if head in ("npm", "pnpm", "yarn", "npx"):
        _add_if_exists("package.json")
        if "tsc" in lower_tokens:
            _add_if_exists("tsconfig.json")
        if "vitest" in lower_tokens:
            for cfg_name in ("vitest.config.ts", "vitest.config.js", "vitest.config.mjs", "vite.config.ts", "vite.config.js"):
                _add_if_exists(cfg_name)
    elif head == "pytest" or (head in ("python", "python3", "py") and "-m" in lower_tokens and "pytest" in lower_tokens):
        for cfg_name in ("pytest.ini", "pyproject.toml", "setup.cfg", "conftest.py"):
            _add_if_exists(cfg_name)

    return sorted(found.items(), key=lambda kv: kv[0])


class VerificationManifest:
    """
    Disk-backed Run Manifest pinning phase verification commands and referenced workspace
    verification scripts/configs under `<state_dir>/verification_manifest.json`.
    """

    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config
        self.workspace_root = config.workspace_dir.resolve()
        self.manifest_path = config.orchestrator_dir / VERIFICATION_MANIFEST_FILENAME

    def _load(self) -> Dict[str, Any]:
        raw = read_json_safe(self.manifest_path, default=None)
        if isinstance(raw, dict) and isinstance(raw.get("phases"), dict):
            return raw
        return {
            "schema_version": VERIFICATION_MANIFEST_SCHEMA_VERSION,
            "workspace_root": str(self.workspace_root),
            "plan_id": None,
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
            "phases": {},
        }

    def _save(self, data: Dict[str, Any]) -> None:
        data["schema_version"] = VERIFICATION_MANIFEST_SCHEMA_VERSION
        data["workspace_root"] = str(self.workspace_root)
        data["updated_at"] = utc_now_iso()
        atomic_write_json(self.manifest_path, data)

    def pin_phase(
        self,
        phase_id: int,
        commands: List[str],
        *,
        plan_id: Optional[str] = None,
        extra_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        clean_cmds = [c.strip() for c in commands if c and c.strip()]
        pinned_files: Dict[str, Dict[str, Any]] = {}

        targets: Dict[str, Path] = {}
        for cmd in clean_cmds:
            for rel_posix, resolved in extract_command_target_files(cmd, self.workspace_root):
                targets[rel_posix] = resolved
        for extra in extra_files or []:
            res = _safe_resolve_workspace_file(self.workspace_root, extra)
            if res is not None:
                targets[res[0]] = res[1]

        for rel_posix, resolved in sorted(targets.items()):
            pinned_files[rel_posix] = {
                "sha256": sha256_file(resolved),
                "size_bytes": resolved.stat().st_size,
            }

        entry: Dict[str, Any] = {
            "phase_id": int(phase_id),
            "commands": clean_cmds,
            "commands_sha256": _canonical_commands_digest(clean_cmds),
            "pinned_files": pinned_files,
            "pinned_at": utc_now_iso(),
        }

        data = self._load()
        if plan_id is not None:
            data["plan_id"] = plan_id
        data.setdefault("phases", {})[str(int(phase_id))] = entry
        self._save(data)
        return entry

    def pin_plan(self, plan: Any) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "schema_version": VERIFICATION_MANIFEST_SCHEMA_VERSION,
            "workspace_root": str(self.workspace_root),
            "plan_id": getattr(plan, "plan_id", None),
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
            "phases": {},
        }
        for phase in getattr(plan, "phases", []) or []:
            cmds = [c.strip() for c in (getattr(phase, "verification_commands", None) or []) if c and c.strip()]
            if not cmds:
                continue
            targets: Dict[str, Path] = {}
            for cmd in cmds:
                for rel_posix, resolved in extract_command_target_files(cmd, self.workspace_root):
                    targets[rel_posix] = resolved
            pinned_files = {
                rel_posix: {
                    "sha256": sha256_file(resolved),
                    "size_bytes": resolved.stat().st_size,
                }
                for rel_posix, resolved in sorted(targets.items())
            }
            pid = int(phase.id)
            data["phases"][str(pid)] = {
                "phase_id": pid,
                "commands": cmds,
                "commands_sha256": _canonical_commands_digest(cmds),
                "pinned_files": pinned_files,
                "pinned_at": utc_now_iso(),
            }
        self._save(data)
        return data

    def get_phase_pin(self, phase_id: int) -> Optional[Dict[str, Any]]:
        if not self.manifest_path.is_file():
            return None
        data = self._load()
        entry = data.get("phases", {}).get(str(int(phase_id)))
        return dict(entry) if isinstance(entry, dict) else None

    def verify_phase_pre_run(
        self,
        phase_id: int,
        commands: List[str],
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        Verify pinned commands and pinned verification files before executing checks.
        Returns `(ok, violations)`. If the phase is not pinned, returns `(True, [])`.
        """
        pin = self.get_phase_pin(phase_id)
        if pin is None:
            return True, []

        violations: List[Dict[str, Any]] = []
        clean_cmds = [c.strip() for c in commands if c and c.strip()]
        pinned_cmds = [str(c).strip() for c in (pin.get("commands") or []) if str(c).strip()]
        expected_cmd_sha = str(pin.get("commands_sha256") or "")
        actual_cmd_sha = _canonical_commands_digest(clean_cmds)

        if clean_cmds != pinned_cmds or (expected_cmd_sha and actual_cmd_sha != expected_cmd_sha):
            violations.append(
                {
                    "code": "VERIFICATION_COMMANDS_TAMPERED",
                    "phase_id": int(phase_id),
                    "expected_commands": pinned_cmds,
                    "observed_commands": clean_cmds,
                }
            )

        pinned_files = pin.get("pinned_files") or {}
        if isinstance(pinned_files, dict):
            for rel_posix, meta in sorted(pinned_files.items()):
                if not isinstance(meta, dict):
                    continue
                expected_sha = str(meta.get("sha256") or "")
                expected_size = int(meta.get("size_bytes", -1))
                cand = self.workspace_root / rel_posix
                if cand.is_symlink():
                    violations.append(
                        {
                            "code": "VERIFICATION_SCRIPT_SYMLINK_TAMPERED",
                            "path": rel_posix,
                            "expected_sha256": expected_sha,
                        }
                    )
                    continue
                if not cand.is_file():
                    violations.append(
                        {
                            "code": "VERIFICATION_SCRIPT_MISSING",
                            "path": rel_posix,
                            "expected_sha256": expected_sha,
                        }
                    )
                    continue
                try:
                    resolved = cand.resolve()
                    resolved.relative_to(self.workspace_root)
                    actual_sha = sha256_file(resolved)
                    actual_size = resolved.stat().st_size
                except Exception as err:
                    violations.append(
                        {
                            "code": "VERIFICATION_SCRIPT_UNREADABLE",
                            "path": rel_posix,
                            "error": str(err),
                        }
                    )
                    continue
                if actual_sha != expected_sha or (expected_size >= 0 and actual_size != expected_size):
                    violations.append(
                        {
                            "code": "VERIFICATION_SCRIPT_TAMPERED",
                            "path": rel_posix,
                            "expected_sha256": expected_sha,
                            "observed_sha256": actual_sha,
                        }
                    )

        return len(violations) == 0, violations

    def snapshot_command_targets(self, commands: List[str]) -> Dict[str, Dict[str, Any]]:
        """Capture streaming SHA-256 of workspace scripts/configs referenced by `commands`."""
        snap: Dict[str, Dict[str, Any]] = {}
        for cmd in commands:
            for rel_posix, resolved in extract_command_target_files(cmd, self.workspace_root):
                if rel_posix in snap:
                    continue
                try:
                    snap[rel_posix] = {
                        "path": resolved,
                        "sha256": sha256_file(resolved),
                        "size_bytes": resolved.stat().st_size,
                    }
                except OSError:
                    continue
        return snap

    def verify_post_run(
        self,
        phase_id: int,
        pre_targets: Dict[str, Dict[str, Any]],
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        Detect TOCTOU mutations to command-referenced verification scripts/configs OR
        pinned phase verification files that occurred DURING command execution.
        """
        violations: List[Dict[str, Any]] = []
        checked: set[str] = set()

        def _check_one(rel_posix: str, expected_sha: str, expected_size: int) -> None:
            if rel_posix in checked:
                return
            checked.add(rel_posix)
            cand = self.workspace_root / rel_posix
            if cand.is_symlink():
                violations.append(
                    {
                        "code": "VERIFICATION_TOCTOU_SYMLINK",
                        "path": rel_posix,
                        "expected_sha256": expected_sha,
                    }
                )
                return
            if not cand.is_file():
                violations.append(
                    {
                        "code": "VERIFICATION_TOCTOU_DELETED",
                        "path": rel_posix,
                        "expected_sha256": expected_sha,
                    }
                )
                return
            try:
                resolved = cand.resolve()
                resolved.relative_to(self.workspace_root)
                actual_sha = sha256_file(resolved)
                actual_size = resolved.stat().st_size
            except Exception as err:
                violations.append(
                    {
                        "code": "VERIFICATION_TOCTOU_UNREADABLE",
                        "path": rel_posix,
                        "error": str(err),
                    }
                )
                return
            if actual_sha != expected_sha or (expected_size >= 0 and actual_size != expected_size):
                violations.append(
                    {
                        "code": "VERIFICATION_TOCTOU_MODIFIED",
                        "path": rel_posix,
                        "expected_sha256": expected_sha,
                        "observed_sha256": actual_sha,
                    }
                )

        for rel_posix, meta in sorted(pre_targets.items()):
            _check_one(rel_posix, str(meta.get("sha256") or ""), int(meta.get("size_bytes", -1)))

        pin = self.get_phase_pin(phase_id)
        if pin is not None and isinstance(pin.get("pinned_files"), dict):
            for rel_posix, meta in sorted(pin["pinned_files"].items()):
                if isinstance(meta, dict):
                    _check_one(rel_posix, str(meta.get("sha256") or ""), int(meta.get("size_bytes", -1)))

        return len(violations) == 0, violations
