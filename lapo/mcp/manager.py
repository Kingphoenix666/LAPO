"""
Subprocess lifecycle manager for the built-in LAPO v1.6.0 MCP Server.

Design principles:
- Zero MCP SDK dependency in the parent process (runs inside LAPO's main Python >= 3.10 GUI/CLI).
- Launches the isolated `.venv_mcp` interpreter as a child process.
- Bearer tokens live ONLY in memory and are passed via `LAPO_MCP_AUTH_TOKEN` environment
  variable (never on CLI arguments and never written to disk).
- Synchronizes Multi-Workspace & Custom Rules to `<LAPO_DATA_DIR>/mcp_registry.json` (zero secrets)
  so changes saved from the GUI hot-reload inside the running server without restarting.
- Pre-checks TCP port availability before spawning uvicorn so port conflicts fail fast.
- Captures child stderr into a bounded in-memory ring buffer for GUI diagnostics.
"""

from __future__ import annotations

import collections
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from lapo.config import McpConfig, StateStorageConfig, get_mcp_registry_path
from lapo.mcp.credentials import load_persisted_server_token, save_persisted_server_token
from lapo.mcp.firewall_helper import check_port_available, detect_local_lan_ip, validate_tcp_port
from lapo.mcp.http_auth import generate_bearer_token, is_loopback_host
from lapo.mcp.policies import DEFAULT_MCP_RULE_NAME, McpWorkspaceEntry, normalize_identifier
from lapo.mcp.registry import (
    RegistryConflictError,
    read_mcp_registry_snapshot,
    registry_lock_path,
    save_mcp_registry_file,
)
from lapo.review.journal import shared_interprocess_lock


def find_mcp_python(repo_root: Optional[Path] = None) -> Optional[Path]:
    """
    Locate the isolated `.venv_mcp` Python interpreter (Python >= 3.11 with `mcp` SDK v2).
    Search order:
    1. `LAPO_MCP_PYTHON` environment variable
    2. `<repo_root>/.venv_mcp/Scripts/python.exe` (Windows) or `bin/python` (POSIX)
    3. `<cwd>/.venv_mcp/...`
    """
    env_override = os.environ.get("LAPO_MCP_PYTHON", "").strip()
    if env_override:
        p = Path(env_override).expanduser().resolve()
        if p.is_file():
            return p

    rel_bin = Path("Scripts") / "python.exe" if sys.platform == "win32" else Path("bin") / "python"
    roots: List[Path] = []
    if repo_root is not None:
        roots.append(Path(repo_root).expanduser().resolve())
    # Default repo root inferred from lapo/mcp/manager.py -> parents[2]
    roots.append(Path(__file__).resolve().parents[2])
    roots.append(Path.cwd().resolve())

    seen = set()
    for root in roots:
        key = str(root).lower()
        if key in seen:
            continue
        seen.add(key)
        cand = root / ".venv_mcp" / rel_bin
        if cand.is_file():
            return cand
    return None


def resolve_effective_bind_host(mcp_cfg: McpConfig) -> str:
    """Translate `McpConfig.bind_mode` + `host` into the concrete bind address."""
    mode = str(mcp_cfg.bind_mode or "loopback").strip().lower()
    if mode == "loopback":
        return "127.0.0.1"
    if mode == "lan":
        raw = (mcp_cfg.host or "").strip()
        if raw and not is_loopback_host(raw):
            return raw
        return detect_local_lan_ip()
    return (mcp_cfg.host or "127.0.0.1").strip() or "127.0.0.1"


def resolve_effective_default_rule(mcp_cfg: McpConfig) -> str:
    """Resolve effective primary rule, preserving backward compatibility with legacy `allow_checks`."""
    rule = str(mcp_cfg.default_rule or DEFAULT_MCP_RULE_NAME).strip().lower()
    if rule == "read_only" and mcp_cfg.allow_checks:
        return "read_only_plus_checks"
    return rule


@dataclass
class McpRuntimeStatus:
    running: bool
    pid: Optional[int]
    workspace_dir: Optional[str]
    state_dir: Optional[str]
    bind_host: str
    port: int
    path: str
    endpoint_url: str
    health_url: str
    auth_enabled: bool
    allow_checks: bool
    python_path: Optional[str]
    last_error: Optional[str] = None
    registry_path: Optional[str] = None
    workspaces_count: int = 1


class McpServerManager:
    """Thread-safe controller for starting, stopping, probing, syncing registry, and rotating tokens."""

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        mcp_python: Optional[Path] = None,
        initial_token: Optional[str] = None,
        registry_path: Optional[Path] = None,
        credential_vault_path: Optional[Path] = None,
    ) -> None:
        self._repo_root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[2]
        self._explicit_python = Path(mcp_python).resolve() if mcp_python else None
        self._registry_path = Path(registry_path).expanduser().resolve() if registry_path else None
        self._credential_vault_path = (
            Path(credential_vault_path).expanduser().resolve() if credential_vault_path else None
        )
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._log_thread: Optional[threading.Thread] = None
        self._logs: Deque[str] = collections.deque(maxlen=250)
        env_tok = (initial_token or os.environ.get("LAPO_MCP_AUTH_TOKEN") or "").strip()
        if env_tok:
            self._auth_token: str = env_tok
        else:
            persisted = load_persisted_server_token(self._credential_vault_path)
            if persisted:
                self._auth_token = persisted
            else:
                self._auth_token = generate_bearer_token()
                try:
                    save_persisted_server_token(self._auth_token, vault_path=self._credential_vault_path)
                except Exception:
                    pass
        self._active_workspace: Optional[Path] = None
        self._active_state_dir: Optional[Path] = None
        self._active_mcp_cfg: McpConfig = McpConfig()
        self._active_bind_host: str = "127.0.0.1"
        self._last_error: Optional[str] = None

    @property
    def auth_token(self) -> str:
        with self._lock:
            return self._auth_token

    def get_registry_path(self) -> Path:
        if self._registry_path is not None:
            return self._registry_path
        return get_mcp_registry_path()

    def set_auth_token(self, token: str, *, restart_if_running: bool = False) -> str:
        """Set a custom Bearer token and persist it encrypted outside workspaces."""
        cleaned = str(token or "").strip()
        if not cleaned:
            raise ValueError("Bearer token cannot be empty.")
        if any(ch.isspace() for ch in cleaned):
            raise ValueError("Bearer token must not contain spaces or newlines.")
        with self._lock:
            self._auth_token = cleaned
            try:
                save_persisted_server_token(cleaned, vault_path=self._credential_vault_path)
            except Exception:
                pass
            was_running = self.is_running()
            ws = self._active_workspace
            st_dir = self._active_state_dir
            cfg = self._active_mcp_cfg
        if was_running and restart_if_running and ws is not None:
            self.stop()
            self.start(ws, cfg, state_dir=st_dir)
        return cleaned

    def get_python_executable(self) -> Optional[Path]:
        if self._explicit_python and self._explicit_python.is_file():
            return self._explicit_python
        return find_mcp_python(self._repo_root)

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def recent_logs(self, limit: int = 80) -> List[str]:
        with self._lock:
            items = list(self._logs)
        return items[-limit:] if limit > 0 else items

    def rotate_token(self, *, restart_if_running: bool = True) -> str:
        """Generate a new 256-bit Bearer token, persist it encrypted, and optionally restart the running server."""
        with self._lock:
            self._auth_token = generate_bearer_token()
            new_tok = self._auth_token
            try:
                save_persisted_server_token(new_tok, vault_path=self._credential_vault_path)
            except Exception:
                pass
            was_running = self.is_running()
            ws = self._active_workspace
            st_dir = self._active_state_dir
            cfg = self._active_mcp_cfg
        if was_running and restart_if_running and ws is not None:
            self.stop()
            self.start(ws, cfg, state_dir=st_dir)
        return new_tok

    def sync_registry(
        self,
        workspace_dir: Path,
        mcp_cfg: McpConfig,
        *,
        state_storage: Optional[StateStorageConfig] = None,
        state_dir: Optional[Path] = None,
        registry_path: Optional[Path] = None,
        expected_revision: Optional[str] = None,
        replace_existing: bool = False,
    ) -> Path:
        """
        Persist the effective Multi-Workspace & Custom Rules registry to `mcp_registry.json`
        under an inter-process lock with optional CAS (`expected_revision`).
        By default (`replace_existing=False`), reconciles with any live entries on disk so
        concurrent VS Code / CLI edits are never silently clobbered.
        """
        ws = Path(workspace_dir).expanduser().resolve()
        resolved_state: Optional[Path] = None
        if state_dir is not None:
            resolved_state = Path(state_dir).expanduser().resolve()
        elif state_storage is not None:
            resolved_state = state_storage.validate_against_workspace(ws)

        eff_rule = resolve_effective_default_rule(mcp_cfg)
        target = Path(registry_path).expanduser().resolve() if registry_path else self.get_registry_path()
        target.parent.mkdir(parents=True, exist_ok=True)

        with shared_interprocess_lock(registry_lock_path(target)):
            disk_snap = read_mcp_registry_snapshot(target)
            if expected_revision is not None and disk_snap.get("exists"):
                cur_rev = str(disk_snap.get("registry_revision") or "")
                if cur_rev != str(expected_revision).strip():
                    raise RegistryConflictError(str(expected_revision).strip(), cur_rev)

            cfg_entries: List[McpWorkspaceEntry] = [
                McpWorkspaceEntry.from_dict(w.to_dict()) for w in (mcp_cfg.workspaces or [])
            ]
            if replace_existing or not disk_snap.get("exists"):
                entries = cfg_entries
            else:
                # Reconcile: start from canonical live disk entries and preserve disk rules
                # unless the caller explicitly passed `replace_existing=True` (with CAS).
                disk_entries: List[McpWorkspaceEntry] = list(disk_snap.get("workspaces") or [])
                disk_by_path = {str(e.workspace_dir).lower(): e for e in disk_entries}
                disk_aliases = {e.alias for e in disk_entries}
                entries = list(disk_entries)
                for ce in cfg_entries:
                    p_key = str(ce.workspace_dir).lower()
                    if p_key in disk_by_path:
                        de = disk_by_path[p_key]
                        if de.state_dir is None and ce.state_dir is not None:
                            de.state_dir = ce.state_dir
                    elif ce.alias not in disk_aliases:
                        entries.append(ce)
                        disk_by_path[p_key] = ce
                        disk_aliases.add(ce.alias)

            # Ensure the currently opened workspace is always represented in the registry
            ws_key = str(ws).lower()
            existing_aliases = {e.alias for e in entries}
            matched_alias: Optional[str] = None
            for e in entries:
                if str(e.workspace_dir).lower() == ws_key:
                    matched_alias = e.alias
                    if e.state_dir is None and resolved_state is not None:
                        e.state_dir = resolved_state
                    break

            if matched_alias is None:
                base_alias = normalize_identifier(ws.name or "default", fallback="default").lower()
                alias = base_alias
                suffix = 2
                while alias in existing_aliases:
                    alias = f"{base_alias}_{suffix}"
                    suffix += 1
                entries.insert(
                    0,
                    McpWorkspaceEntry(
                        alias=alias,
                        workspace_dir=ws,
                        state_dir=resolved_state,
                        rule_name=eff_rule,
                        enabled=True,
                        is_default=not any(e.is_default for e in entries),
                        description="Active LAPO workspace",
                    ),
                )
                matched_alias = alias

            merged_rules = dict(disk_snap.get("custom_rules") or {})
            merged_rules.update(mcp_cfg.custom_rules or {})
            default_alias = next((e.alias for e in entries if e.is_default and e.enabled), None) or matched_alias
            save_mcp_registry_file(
                target,
                workspaces=entries,
                custom_rules=merged_rules,
                default_rule=eff_rule,
                default_workspace_alias=default_alias,
            )

        with self._lock:
            self._active_mcp_cfg = McpConfig.from_dict(mcp_cfg.to_safe_dict())
        return target

    def build_command_and_env(
        self,
        workspace_dir: Path,
        mcp_cfg: McpConfig,
        *,
        state_storage: Optional[StateStorageConfig] = None,
        state_dir: Optional[Path] = None,
        python_exe: Optional[Path] = None,
        registry_path: Optional[Path] = None,
        credential_vault_path: Optional[Path] = None,
    ) -> Tuple[List[str], Dict[str, str], str]:
        """Build the subprocess argv, sanitized environment (token via env only), and bind host."""
        py = python_exe or self.get_python_executable()
        if py is None:
            raise FileNotFoundError(
                "Isolated MCP Python environment (`.venv_mcp`) not found. "
                "Create `.venv_mcp` (Python 3.11+) or set LAPO_MCP_PYTHON."
            )

        ws = Path(workspace_dir).expanduser().resolve()
        if not ws.is_dir():
            raise ValueError(f"Workspace directory does not exist: {ws}")

        port = validate_tcp_port(mcp_cfg.port)
        bind_host = resolve_effective_bind_host(mcp_cfg)

        resolved_state: Optional[Path] = None
        if state_dir is not None:
            resolved_state = Path(state_dir).expanduser().resolve()
        elif state_storage is not None:
            resolved_state = state_storage.validate_against_workspace(ws)

        eff_rule = resolve_effective_default_rule(mcp_cfg)
        reg_file = self.sync_registry(
            ws,
            mcp_cfg,
            state_storage=state_storage,
            state_dir=resolved_state,
            registry_path=registry_path,
        )

        cmd: List[str] = [
            str(py),
            "-m",
            "lapo.mcp",
            "--workspace",
            str(ws),
            "--registry",
            str(reg_file),
            "--rule",
            eff_rule,
            "--transport",
            "streamable-http",
            "--host",
            bind_host,
            "--port",
            str(port),
            "--path",
            mcp_cfg.path,
            "--log-level",
            "INFO",
        ]
        if resolved_state is not None:
            cmd.extend(["--state-dir", str(resolved_state)])
        eff_vault = (
            Path(credential_vault_path).expanduser().resolve()
            if credential_vault_path is not None
            else self._credential_vault_path
        )
        if eff_vault is not None:
            cmd.extend(["--credential-vault", str(eff_vault)])
        if not mcp_cfg.allow_checks and eff_rule == "read_only":
            cmd.append("--read-only-only")
        if mcp_cfg.stateless_http:
            cmd.append("--stateless-http")
        if getattr(mcp_cfg, "local_owner_auto_admin", True):
            cmd.append("--local-owner-auto-admin")
        if getattr(mcp_cfg, "team_host_mode", False):
            cmd.append("--team-host")
            if getattr(mcp_cfg, "behind_tls_proxy", False):
                cmd.append("--behind-tls-proxy")
            elif getattr(mcp_cfg, "auto_tls", True):
                cmd.append("--auto-tls")
            if getattr(mcp_cfg, "team_pull_mirror_enabled", False):
                cmd.append("--enable-pull-mirror")
        for h in mcp_cfg.allowed_hosts:
            cmd.extend(["--allowed-host", h])
        for o in mcp_cfg.allowed_origins:
            cmd.extend(["--allowed-origin", o])
        for ip in mcp_cfg.allowed_client_ips:
            cmd.extend(["--allow-client-ip", ip])

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["LAPO_MCP_AUTH_TOKEN"] = self.auth_token
        return cmd, env, bind_host

    def start(
        self,
        workspace_dir: Path,
        mcp_cfg: McpConfig,
        *,
        state_storage: Optional[StateStorageConfig] = None,
        state_dir: Optional[Path] = None,
        credential_vault_path: Optional[Path] = None,
        startup_wait_s: float = 2.0,
    ) -> McpRuntimeStatus:
        """Start the MCP HTTP server subprocess after verifying port availability."""
        with self._lock:
            if self.is_running():
                self.stop()

            self._last_error = None
            cmd, env, bind_host = self.build_command_and_env(
                workspace_dir,
                mcp_cfg,
                state_storage=state_storage,
                state_dir=state_dir,
                credential_vault_path=credential_vault_path,
            )

            port_ok, port_msg = check_port_available(bind_host, mcp_cfg.port)
            if not port_ok:
                self._last_error = port_msg
                raise OSError(port_msg)

            creationflags = 0
            if sys.platform == "win32" and hasattr(subprocess, "CREATE_NO_WINDOW"):
                creationflags = subprocess.CREATE_NO_WINDOW

            self._logs.clear()
            proc = subprocess.Popen(
                cmd,
                cwd=str(self._repo_root),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            self._proc = proc
            self._active_workspace = Path(workspace_dir).expanduser().resolve()
            self._active_state_dir = (
                Path(state_dir).expanduser().resolve()
                if state_dir is not None
                else (state_storage.resolve_state_root(self._active_workspace) if state_storage else None)
            )
            self._active_mcp_cfg = McpConfig.from_dict(mcp_cfg.to_safe_dict())
            self._active_bind_host = bind_host

            t = threading.Thread(target=self._drain_stderr, args=(proc,), daemon=True, name="lapo-mcp-stderr")
            t.start()
            self._log_thread = t

        # Briefly wait to verify the process did not crash immediately on startup
        deadline = time.monotonic() + max(0.2, float(startup_wait_s))
        while time.monotonic() < deadline:
            if not self.is_running():
                rc = proc.returncode
                tail = "\n".join(self.recent_logs(10))
                err_msg = f"MCP server exited prematurely (code={rc}).\n{tail}".strip()
                with self._lock:
                    self._last_error = err_msg
                raise RuntimeError(err_msg)
            ok, _ = self.probe_health(timeout=0.35)
            if ok:
                break
            time.sleep(0.12)

        return self.status()

    def _drain_stderr(self, proc: subprocess.Popen[str]) -> None:
        pipe = proc.stderr
        if pipe is None:
            return
        try:
            for line in pipe:
                clean = line.rstrip("\r\n")
                if clean:
                    with self._lock:
                        self._logs.append(clean)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def stop(self, timeout_s: float = 4.0) -> None:
        """Gracefully terminate the running MCP server subprocess."""
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=max(0.5, float(timeout_s)))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
        except Exception:
            pass

    def probe_health(self, timeout: float = 1.5) -> Tuple[bool, Dict[str, Any]]:
        """Query `/healthz` directly bypassing system proxies (supports HTTPS when auto-TLS is active)."""
        import ssl

        st = self.status()
        probe_host = "127.0.0.1" if st.bind_host in ("0.0.0.0", "::") else st.bind_host
        use_https = st.endpoint_url.startswith("https://")
        scheme = "https" if use_https else "http"
        url = f"{scheme}://{probe_host}:{st.port}/healthz"
        handlers: List[Any] = [urllib.request.ProxyHandler({})]
        if use_https:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(url, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw.strip() else {"status": "ok"}
                return int(getattr(resp, "status", 200)) == 200, data
        except Exception as err:
            return False, {"error": str(err), "url": url}

    def status(self) -> McpRuntimeStatus:
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            pid = self._proc.pid if running and self._proc is not None else None
            cfg = self._active_mcp_cfg
            host = self._active_bind_host
            port = cfg.port
            path = cfg.path
            py = self.get_python_executable()
            display_host = detect_local_lan_ip() if host in ("0.0.0.0", "::") else host
            ws_count = max(1, len(cfg.workspaces))
            use_https = bool(getattr(cfg, "team_host_mode", False) and getattr(cfg, "auto_tls", True) and not getattr(cfg, "behind_tls_proxy", False))
            scheme = "https" if use_https else "http"
            return McpRuntimeStatus(
                running=running,
                pid=pid,
                workspace_dir=str(self._active_workspace) if self._active_workspace else None,
                state_dir=str(self._active_state_dir) if self._active_state_dir else None,
                bind_host=host,
                port=port,
                path=path,
                endpoint_url=f"{scheme}://{display_host}:{port}{path}",
                health_url=f"{scheme}://{display_host}:{port}/healthz",
                auth_enabled=True,
                allow_checks=cfg.allow_checks,
                python_path=str(py) if py else None,
                last_error=self._last_error,
                registry_path=str(self.get_registry_path()),
                workspaces_count=ws_count,
            )