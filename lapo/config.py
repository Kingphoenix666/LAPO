"""Dynamic runtime configuration, shared GUI/CLI settings validation, proxy failover, and backup/terminal profiles."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

from lapo.mcp.policies import (
    BUILTIN_MCP_RULE_PRESETS,
    DEFAULT_MCP_RULE_NAME,
    McpRuleProfile,
    McpWorkspaceEntry,
    list_all_rule_profiles,
    normalize_identifier,
    resolve_rule_profile,
)
from lapo.models import (
    SUPPORTED_REASONING_EFFORTS,
    atomic_write_json,
    normalize_reasoning_budget_tokens,
    normalize_reasoning_effort,
    read_json_safe,
)
from lapo.supervision.models import LayaConfig, SUPPORTED_LAYA_MODES


ContextSetting = Union[str, int]  # "auto" or integer token ceiling

DEFAULT_API_BASE_URL = "http://127.0.0.1:47831/v1"
DEFAULT_API_KEY = "strata-local"
NO_PROXY_HOSTS = "127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
LOCAL_BYPASS_PROXIES: Dict[str, Optional[str]] = {"http": None, "https": None}

SUPPORTED_TOOL_PROTOCOLS = ("auto", "native", "text")
SUPPORTED_TERMINAL_PROFILES = ("restricted", "approved_full_access", "trusted_full_access")
SUPPORTED_TERMINAL_SHELLS = ("auto", "powershell", "cmd", "bash", "zsh")
SUPPORTED_LOCKED_FILE_POLICIES = ("auto_restore", "warn_only", "quarantine")
SUPPORTED_EXECUTOR_REQUEST_POLICIES = ("manual_approval", "auto_reject_ignorable")
SUPPORTED_BACKUP_UNITS = ("minutes", "hours")
SUPPORTED_BACKUP_STORAGE_MODES = ("lapo_data", "custom", "workspace")
SUPPORTED_STATE_STORAGE_MODES = ("lapo_data", "custom", "workspace")
SUPPORTED_MCP_TRANSPORTS = ("stdio", "streamable-http")
SUPPORTED_MCP_BIND_MODES = ("loopback", "lan", "custom")
SUPPORTED_SAMPLING_OVERRIDE_KEYS: Tuple[str, ...] = (
    "top_p",
    "top_k",
    "min_p",
    "presence_penalty",
    "repetition_penalty",
)
QWEN4_THINKING_SAMPLING_DEFAULTS: Dict[str, Any] = {
    "top_p": 0.95,
    "top_k": 20,
    "min_p": 0.0,
    "presence_penalty": 0.0,
    "repetition_penalty": 1.0,
}


def normalize_sampling_overrides(raw: Any) -> Optional[Dict[str, Any]]:
    """Validate optional model-scoped sampling overrides; None or empty dict collapses to None."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("sampling_overrides must be a dict or None.")
    cleaned: Dict[str, Any] = {}
    for k, v in raw.items():
        key = str(k).strip()
        if key not in SUPPORTED_SAMPLING_OVERRIDE_KEYS:
            raise ValueError(
                f"Unsupported sampling override key '{key}'. Allowed: {SUPPORTED_SAMPLING_OVERRIDE_KEYS}."
            )
        if v is None:
            continue
        if isinstance(v, bool):
            raise ValueError(f"sampling_overrides['{key}'] cannot be bool.")
        if key == "top_k":
            if isinstance(v, float):
                if not math.isfinite(v) or not v.is_integer():
                    raise ValueError("sampling_overrides['top_k'] must be a finite integer >= 0.")
            try:
                iv = int(v)
            except (TypeError, ValueError) as exc:
                raise ValueError("sampling_overrides['top_k'] must be a finite integer >= 0.") from exc
            if iv < 0:
                raise ValueError("sampling_overrides['top_k'] must be >= 0.")
            cleaned[key] = iv
        else:
            try:
                fv = float(v)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"sampling_overrides['{key}'] must be a finite number.") from exc
            if not math.isfinite(fv):
                raise ValueError(f"sampling_overrides['{key}'] must be finite (NaN/Infinity not allowed).")
            if key == "top_p" and not (0.0 < fv <= 1.0):
                raise ValueError("sampling_overrides['top_p'] must be in (0.0, 1.0].")
            if key == "min_p" and not (0.0 <= fv <= 1.0):
                raise ValueError("sampling_overrides['min_p'] must be in [0.0, 1.0].")
            if key == "presence_penalty" and not (-2.0 <= fv <= 2.0):
                raise ValueError("sampling_overrides['presence_penalty'] must be in [-2.0, 2.0].")
            if key == "repetition_penalty" and fv <= 0.0:
                raise ValueError("sampling_overrides['repetition_penalty'] must be > 0.0.")
            cleaned[key] = fv
    return cleaned or None


DEFAULT_BACKUP_EXCLUDES: Tuple[str, ...] = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".orchestrator",
    "backup",
    ".lapo",
)

LEGACY_UI_PREFS_FILE = Path.home() / ".lapo_ui_prefs.json"
_PROXY_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_SLUG_SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def get_lapo_data_dir() -> Path:
    """
    Returns LAPO's dedicated user data directory outside project workspaces.
    Respects `LAPO_DATA_DIR` for portable installs and isolated tests.
    """
    override = os.environ.get("LAPO_DATA_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()

    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return (Path(local_app) / "LAPO").resolve()
        return (Path.home() / "AppData" / "Local" / "LAPO").resolve()

    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "LAPO").resolve()

    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        return (Path(xdg) / "lapo").resolve()
    return (Path.home() / ".local" / "share" / "lapo").resolve()


def get_user_settings_path() -> Path:
    """Canonical path for user-wide LAPO preferences (separate from per-project configs)."""
    return get_lapo_data_dir() / "user_settings.json"


def get_mcp_registry_path() -> Path:
    """Canonical path for the shared Multi-Workspace & Custom Rules MCP registry JSON."""
    return get_lapo_data_dir() / "mcp_registry.json"


def compute_workspace_project_id(workspace_dir: Path) -> str:
    """Stable, filesystem-safe identifier for a workspace directory (avoids name collisions)."""
    resolved = Path(workspace_dir).expanduser().resolve()
    raw_name = resolved.name or "workspace"
    slug = _SLUG_SAFE_RE.sub("_", raw_name).strip("._-") or "workspace"
    digest = hashlib.sha256(str(resolved).lower().encode("utf-8")).hexdigest()[:8]
    return f"{slug[:40]}_{digest}"


def parse_context_size(raw: Union[str, int, None]) -> ContextSetting:
    if raw is None:
        return "auto"
    if isinstance(raw, int):
        if raw < 2048:
            raise ValueError(f"Context ceiling too small ({raw}); minimum is 2048 tokens.")
        return raw

    text = str(raw).strip().lower()
    if not text or text == "auto":
        return "auto"

    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([km]?)", text)
    if not match:
        raise ValueError(
            f"Invalid context value '{raw}'. Use 'auto', an integer (e.g. 32768), or K/M suffix (e.g. 64K, 1M)."
        )

    num = float(match.group(1))
    suffix = match.group(2)
    multiplier = 1
    if suffix == "k":
        multiplier = 1024
    elif suffix == "m":
        multiplier = 1024 * 1024

    tokens = int(num * multiplier)
    if tokens < 2048:
        raise ValueError(f"Context ceiling too small ({tokens}); minimum is 2048 tokens.")
    return tokens


def format_token_count(tokens: int) -> str:
    if tokens >= 1024 * 1024:
        return f"{tokens / (1024 * 1024):.2f}M"
    if tokens >= 1024:
        return f"{tokens / 1024:.1f}K"
    return str(tokens)


def _sanitize_export_url(raw_url: Optional[str]) -> Optional[str]:
    if raw_url is None:
        return None
    text = str(raw_url).strip()
    if not text:
        return text
    try:
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

        parts = urlsplit(text)
        netloc = parts.netloc.rsplit("@", 1)[-1] if "@" in parts.netloc else parts.netloc
        sensitive = {
            "api_key",
            "apikey",
            "api-key",
            "key",
            "token",
            "access_token",
            "auth",
            "authorization",
            "secret",
            "password",
            "passwd",
            "x-api-key",
        }
        query = ""
        if parts.query:
            kept = [
                (k, v)
                for k, v in parse_qsl(parts.query, keep_blank_values=True)
                if k.strip().lower() not in sensitive
            ]
            query = urlencode(kept)
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except Exception:
        return text


def normalize_api_base_url(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("API Base URL cannot be empty.")
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        cleaned = f"http://{cleaned}"
    return cleaned


def derive_server_root_url(base_url: str) -> str:
    cleaned = normalize_api_base_url(base_url)
    if cleaned.endswith("/v1"):
        return cleaned[:-3].rstrip("/")
    return cleaned


def normalize_proxy_url(raw: Optional[str]) -> Optional[str]:
    """Normalize proxy strings like `192.168.1.3:38861` -> `http://192.168.1.3:38861`."""
    if raw is None:
        return None
    cleaned = str(raw).strip().rstrip("/")
    if not cleaned:
        return None
    if not _PROXY_SCHEME_RE.match(cleaned):
        cleaned = f"http://{cleaned}"
    return cleaned


def is_private_network_url(url: str) -> bool:
    """True for loopback, RFC1918/private LAN IPs (e.g. MikroTik 192.168.x.x / 10.x.x.x), or .local hosts."""
    try:
        host = (urlparse(url).hostname or "").strip().lower()
        if not host:
            return False
        if host in {"127.0.0.1", "localhost", "::1"} or host.endswith(".local"):
            return True
        ip = ipaddress.ip_address(host)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local)
    except ValueError:
        return False
    except Exception:
        return False


def probe_proxy_tcp(proxy_url: Optional[str], timeout: float = 1.2) -> bool:
    """Fast TCP connectivity check for an HTTP/SOCKS proxy endpoint."""
    norm = normalize_proxy_url(proxy_url)
    if not norm:
        return False
    try:
        parsed = urlparse(norm)
        host = parsed.hostname
        port = parsed.port
        if not host or not port:
            return False
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def resolve_active_proxy(
    primary_proxy: Optional[str],
    fallback_proxy: Optional[str],
    timeout: float = 1.2,
) -> Tuple[Optional[str], str]:
    """
    Test primary proxy first, then fallback proxy.
    Returns `(active_proxy_url, route_label)` where route_label is one of:
    'primary', 'fallback', 'none_configured', or 'unreachable_direct'.
    """
    p1 = normalize_proxy_url(primary_proxy)
    p2 = normalize_proxy_url(fallback_proxy)
    if not p1 and not p2:
        return None, "none_configured"

    if p1 and probe_proxy_tcp(p1, timeout=timeout):
        return p1, "primary"
    if p2 and probe_proxy_tcp(p2, timeout=timeout):
        return p2, "fallback"
    return None, "unreachable_direct"


LAPO_PROFILE_HELP_TEXT = (
    "This preset controls LAPO's own context budget, output budget, and orchestration safeguards. "
    "It does not load a model, change the Strata engine, enable Loop/Drafting/Batch, or apply "
    "GPU/VRAM/SSD engine flags. Listed engine/flag metadata is for reference only."
)
LAPO_EXECUTION_PROFILES: Dict[str, Dict[str, Any]] = {
    "gyro_m_256k_native": {
        "label": "Heavy / Architect (Gyro-M 256K Native int8)",
        "context_setting": 262144,
        "max_gen_tokens": 32768,
        "thought_watchdog_max_chars": 32000,
        "recommended_engine": "0.1.67",
        "tested_engines": ["0.1.67"],
        "verified_on_hardware": True,
        "budget_caution": "High context (256K) with --kv-resident 32768 and --vram-reserve-mib 1024; monitor VRAM/RAM headroom.",
        "strata_flags": [
            "--max-context",
            "262144",
            "--kv",
            "int8",
            "--kv-resident",
            "32768",
            "--vram-reserve-mib",
            "1024",
            "--mmap-experts",
            "--spec",
            "4",
            "--spec-min-p",
            "0.5",
        ],
    },
    "gyro_m_512k": {
        "label": "Deep Context (Gyro-M 512K YARN int8)",
        "context_setting": 524288,
        "max_gen_tokens": 32768,
        "thought_watchdog_max_chars": 36000,
        "recommended_engine": "0.1.64",
        "tested_engines": ["0.1.64"],
        "verified_on_hardware": False,
        "budget_caution": "512K YARN context with --mmap-experts; high memory footprint on 12GB VRAM / 32GB RAM systems.",
        "strata_flags": [
            "--max-context",
            "524288",
            "--rope-scaling",
            "yarn",
            "--rope-scale",
            "2",
            "--kv",
            "int8",
            "--mmap-experts",
            "--vram-reserve-mib",
            "512",
            "--spec",
            "4",
            "--spec-min-p",
            "0.5",
        ],
    },
    "coder_iq1_m_128k": {
        "label": "Fast Coder (Coder IQ1_M 128K int8)",
        "context_setting": 131072,
        "max_gen_tokens": 32768,
        "thought_watchdog_max_chars": 24000,
        "recommended_engine": "0.1.67",
        "tested_engines": [],
        "verified_on_hardware": False,
        "budget_caution": "Experimental 128K context scaling for Coder IQ1_M; verify stability before unattended runs.",
        "strata_flags": [
            "--max-context",
            "131072",
            "--kv",
            "int8",
            "--kv-resident",
            "32768",
            "--vram-reserve-mib",
            "1024",
            "--resident-experts",
        ],
    },
    "coder_iq1_m_64k": {
        "label": "Lightweight Coder (Coder IQ1_M 64K k8v4)",
        "context_setting": 65536,
        "max_gen_tokens": 32768,
        "thought_watchdog_max_chars": 20000,
        "recommended_engine": "0.1.66",
        "tested_engines": ["0.1.66"],
        "verified_on_hardware": True,
        "budget_caution": "Uses --resident-experts at 64K context; verify available VRAM before enabling.",
        "strata_flags": [
            "--max-context",
            "65536",
            "--kv",
            "k8v4",
            "--resident-experts",
            "--spec",
            "4",
            "--spec-min-p",
            "0.5",
        ],
    },
    "coder_iq1_m_64k_mtp_int8": {
        "label": "Coder IQ1_M (64K int8 + MTP Draft)",
        "context_setting": 65536,
        "max_gen_tokens": 32768,
        "thought_watchdog_max_chars": 20000,
        "recommended_engine": "0.1.66",
        "tested_engines": ["0.1.66"],
        "verified_on_hardware": True,
        "budget_caution": "Ablation profile with --draft mtp and int8 KV at 64K context.",
        "env": {"STRATA_HC_SPLIT": "0"},
        "strata_flags": [
            "--max-context",
            "65536",
            "--kv",
            "int8",
            "--draft",
            "mtp",
            "--resident-experts",
            "--spec",
            "4",
            "--spec-min-p",
            "0.5",
        ],
    },
}

# Backward-compatible alias preserved in v1.4.4 for existing consumers and saved configs.
STRATA_HOTROD_PROFILES: Dict[str, Dict[str, Any]] = LAPO_EXECUTION_PROFILES


@dataclass
class TerminalConfig:
    """
    Shared terminal execution & security policy (validated identically by GUI and CLI).
    Note: Full Access profiles are an explicit trust choice, NOT an OS sandbox.
    """

    profile: str = "restricted"  # "restricted" | "approved_full_access" | "trusted_full_access"
    trusted_full_access_acknowledged: bool = False
    shell: str = "auto"  # "auto" | "powershell" | "cmd" | "bash" | "zsh"
    command_timeout_s: int = 300
    redact_secrets: bool = True
    locked_file_policy: str = "auto_restore"  # "auto_restore" | "warn_only" | "quarantine"

    def __post_init__(self) -> None:
        self.profile = str(self.profile or "restricted").strip().lower()
        if self.profile not in SUPPORTED_TERMINAL_PROFILES:
            raise ValueError(
                f"Invalid terminal profile '{self.profile}'. Must be one of {SUPPORTED_TERMINAL_PROFILES}."
            )
        self.trusted_full_access_acknowledged = bool(self.trusted_full_access_acknowledged)
        if self.profile == "trusted_full_access" and not self.trusted_full_access_acknowledged:
            raise ValueError(
                "Terminal profile 'trusted_full_access' requires explicit opt-in "
                "(trusted_full_access_acknowledged=True)."
            )

        self.shell = str(self.shell or "auto").strip().lower()
        if self.shell not in SUPPORTED_TERMINAL_SHELLS:
            raise ValueError(
                f"Invalid terminal shell '{self.shell}'. Must be one of {SUPPORTED_TERMINAL_SHELLS}."
            )

        self.command_timeout_s = int(self.command_timeout_s)
        if self.command_timeout_s < 5:
            raise ValueError("terminal.command_timeout_s must be at least 5 seconds.")

        self.redact_secrets = bool(self.redact_secrets)

        self.locked_file_policy = str(self.locked_file_policy or "auto_restore").strip().lower()
        if self.locked_file_policy not in SUPPORTED_LOCKED_FILE_POLICIES:
            raise ValueError(
                f"Invalid locked_file_policy '{self.locked_file_policy}'. "
                f"Must be one of {SUPPORTED_LOCKED_FILE_POLICIES}."
            )

    def display_badge(self) -> str:
        labels = {
            "restricted": "Restricted",
            "approved_full_access": "Full Access (Approved)",
            "trusted_full_access": "Full Access (Trusted)",
        }
        return labels.get(self.profile, self.profile)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "trusted_full_access_acknowledged": self.trusted_full_access_acknowledged,
            "shell": self.shell,
            "command_timeout_s": self.command_timeout_s,
            "redact_secrets": self.redact_secrets,
            "locked_file_policy": self.locked_file_policy,
        }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "TerminalConfig":
        if not isinstance(data, dict):
            return cls()
        return cls(
            profile=str(data.get("profile", "restricted")),
            trusted_full_access_acknowledged=bool(data.get("trusted_full_access_acknowledged", False)),
            shell=str(data.get("shell", "auto")),
            command_timeout_s=int(data.get("command_timeout_s", 300)),
            redact_secrets=bool(data.get("redact_secrets", True)),
            locked_file_policy=str(data.get("locked_file_policy", "auto_restore")),
        )


@dataclass
class BackupConfig:
    """
    Shared Phase Milestone & Periodic Snapshot policy (validated identically by GUI and CLI).
    Snapshots are organized as: <backup_root>/phase{N}/backup_YYYYMMDD_HHMMSS/
    """

    enabled: bool = True
    milestone_on_phase_end: bool = True
    periodic_enabled: bool = True
    periodic_interval_value: int = 30
    periodic_interval_unit: str = "minutes"  # "minutes" | "hours"
    storage_mode: str = "lapo_data"  # "lapo_data" | "custom" | "workspace"
    custom_backup_dir: Optional[Path] = None
    max_periodic_per_phase: int = 20  # 0 = unlimited; milestones are never auto-deleted
    disk_warning_mb: int = 1024
    max_total_mb: Optional[int] = None
    exclude_patterns: List[str] = field(default_factory=lambda: list(DEFAULT_BACKUP_EXCLUDES))

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.milestone_on_phase_end = bool(self.milestone_on_phase_end)
        self.periodic_enabled = bool(self.periodic_enabled)

        self.periodic_interval_value = int(self.periodic_interval_value)
        if self.periodic_interval_value < 1:
            raise ValueError("backup.periodic_interval_value must be at least 1.")

        self.periodic_interval_unit = str(self.periodic_interval_unit or "minutes").strip().lower()
        if self.periodic_interval_unit not in SUPPORTED_BACKUP_UNITS:
            raise ValueError(
                f"Invalid backup.periodic_interval_unit '{self.periodic_interval_unit}'. "
                f"Must be one of {SUPPORTED_BACKUP_UNITS}."
            )

        self.storage_mode = str(self.storage_mode or "lapo_data").strip().lower()
        if self.storage_mode not in SUPPORTED_BACKUP_STORAGE_MODES:
            raise ValueError(
                f"Invalid backup.storage_mode '{self.storage_mode}'. "
                f"Must be one of {SUPPORTED_BACKUP_STORAGE_MODES}."
            )

        if self.custom_backup_dir is not None and str(self.custom_backup_dir).strip():
            self.custom_backup_dir = Path(self.custom_backup_dir).expanduser().resolve()
        else:
            self.custom_backup_dir = None

        if self.storage_mode == "custom" and self.custom_backup_dir is None:
            raise ValueError("backup.custom_backup_dir is required when backup.storage_mode='custom'.")

        self.max_periodic_per_phase = int(self.max_periodic_per_phase)
        if self.max_periodic_per_phase < 0:
            raise ValueError("backup.max_periodic_per_phase must be >= 0 (0 = unlimited).")

        self.disk_warning_mb = int(self.disk_warning_mb)
        if self.disk_warning_mb < 0:
            raise ValueError("backup.disk_warning_mb must be >= 0.")

        if self.max_total_mb is not None:
            self.max_total_mb = int(self.max_total_mb)
            if self.max_total_mb < 50:
                raise ValueError("backup.max_total_mb must be at least 50 MB when set.")

        # Always keep critical internal folders excluded to prevent recursive self-copying.
        cleaned: List[str] = []
        seen = set()
        for pat in list(self.exclude_patterns or []) + [".orchestrator", "backup"]:
            norm = str(pat).strip()
            if norm and norm not in seen:
                seen.add(norm)
                cleaned.append(norm)
        self.exclude_patterns = cleaned

    def periodic_interval_seconds(self) -> int:
        if not self.enabled or not self.periodic_enabled:
            return 0
        mult = 3600 if self.periodic_interval_unit == "hours" else 60
        return self.periodic_interval_value * mult

    def resolve_backup_root(self, workspace_dir: Path) -> Path:
        if self.storage_mode == "custom" and self.custom_backup_dir is not None:
            return self.custom_backup_dir
        if self.storage_mode == "workspace":
            return Path(workspace_dir).expanduser().resolve() / "backup"
        return get_lapo_data_dir() / "backups" / compute_workspace_project_id(workspace_dir)

    def display_badge(self) -> str:
        if not self.enabled:
            return "Off"
        parts: List[str] = []
        if self.milestone_on_phase_end:
            parts.append("Phase")
        if self.periodic_enabled:
            unit_short = "h" if self.periodic_interval_unit == "hours" else "m"
            parts.append(f"{self.periodic_interval_value}{unit_short}")
        return " + ".join(parts) if parts else "Manual"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "milestone_on_phase_end": self.milestone_on_phase_end,
            "periodic_enabled": self.periodic_enabled,
            "periodic_interval_value": self.periodic_interval_value,
            "periodic_interval_unit": self.periodic_interval_unit,
            "storage_mode": self.storage_mode,
            "custom_backup_dir": str(self.custom_backup_dir) if self.custom_backup_dir else None,
            "max_periodic_per_phase": self.max_periodic_per_phase,
            "disk_warning_mb": self.disk_warning_mb,
            "max_total_mb": self.max_total_mb,
            "exclude_patterns": list(self.exclude_patterns),
        }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "BackupConfig":
        if not isinstance(data, dict):
            return cls()
        raw_custom = data.get("custom_backup_dir")
        raw_max_total = data.get("max_total_mb")
        return cls(
            enabled=bool(data.get("enabled", True)),
            milestone_on_phase_end=bool(data.get("milestone_on_phase_end", True)),
            periodic_enabled=bool(data.get("periodic_enabled", True)),
            periodic_interval_value=int(data.get("periodic_interval_value", 30)),
            periodic_interval_unit=str(data.get("periodic_interval_unit", "minutes")),
            storage_mode=str(data.get("storage_mode", "lapo_data")),
            custom_backup_dir=Path(raw_custom) if raw_custom else None,
            max_periodic_per_phase=int(data.get("max_periodic_per_phase", 20)),
            disk_warning_mb=int(data.get("disk_warning_mb", 1024)),
            max_total_mb=int(raw_max_total) if raw_max_total is not None else None,
            exclude_patterns=list(data.get("exclude_patterns", DEFAULT_BACKUP_EXCLUDES)),
        )


def state_dir_has_runtime_artifacts(state_dir: Path) -> bool:
    """Return True if `state_dir` contains actual execution, telemetry, report, or review state."""
    if not state_dir.is_dir():
        return False
    for name in (
        "usage.json",
        "phase_execution_plan.json",
        "state.json",
        "journal.json",
        "locks.json",
        "observer_runner_state.json",
        "phase_approval_requests.json",
    ):
        if (state_dir / name).is_file():
            return True
    if (state_dir / "review_journal" / "activity.jsonl").is_file():
        return True
    reports_dir = state_dir / "reports"
    if reports_dir.is_dir():
        try:
            if any(p.is_file() for p in reports_dir.iterdir()):
                return True
        except OSError:
            pass
    return False


@dataclass
class StateStorageConfig:
    """
    Controls where LAPO stores its internal Control Plane state (state.json, journal.json,
    locks.json, phase_execution_plan.json, reports, logs, and per-file backups).

    Modes:
    - `lapo_data`: Decoupled outside the workspace under `<LAPO_DATA_DIR>/state/<project_id>/`
      (auto-uses legacy `<workspace>/.orchestrator/` if it already exists and no external state exists yet).
    - `custom`: User-chosen directory outside (or isolated from) the workspace.
    - `workspace`: Legacy in-workspace `<workspace>/.orchestrator/`.
    """

    storage_mode: str = "lapo_data"  # "lapo_data" | "custom" | "workspace"
    custom_state_dir: Optional[Path] = None

    def __post_init__(self) -> None:
        self.storage_mode = str(self.storage_mode or "lapo_data").strip().lower()
        if self.storage_mode not in SUPPORTED_STATE_STORAGE_MODES:
            raise ValueError(
                f"Invalid state_storage.storage_mode '{self.storage_mode}'. "
                f"Must be one of {SUPPORTED_STATE_STORAGE_MODES}."
            )
        if self.custom_state_dir is not None and str(self.custom_state_dir).strip():
            self.custom_state_dir = Path(self.custom_state_dir).expanduser().resolve()
        else:
            self.custom_state_dir = None
        if self.storage_mode == "custom" and self.custom_state_dir is None:
            raise ValueError(
                "state_storage.custom_state_dir is required when state_storage.storage_mode='custom'."
            )

    def resolve_state_root(self, workspace_dir: Path) -> Path:
        ws = Path(workspace_dir).expanduser().resolve()
        if self.storage_mode == "custom" and self.custom_state_dir is not None:
            return self.custom_state_dir
        if self.storage_mode == "workspace":
            return ws / ".orchestrator"
        external = get_lapo_data_dir() / "state" / compute_workspace_project_id(ws)
        legacy = ws / ".orchestrator"
        if legacy.is_dir():
            if not external.exists():
                return legacy
            if not state_dir_has_runtime_artifacts(external) and state_dir_has_runtime_artifacts(legacy):
                return legacy
        return external

    def validate_against_workspace(self, workspace_dir: Path) -> Path:
        ws = Path(workspace_dir).expanduser().resolve()
        root = self.resolve_state_root(ws).resolve()
        if root == ws:
            raise ValueError(
                "state_storage root cannot be identical to workspace_dir. "
                "Choose a dedicated subdirectory or external folder."
            )
        try:
            ws.relative_to(root)
            raise ValueError(
                f"state_storage root '{root}' cannot be an ancestor directory of workspace_dir '{ws}'."
            )
        except ValueError as err:
            if "cannot be an ancestor" in str(err):
                raise
        return root

    def to_dict(self) -> Dict[str, Any]:
        return {
            "storage_mode": self.storage_mode,
            "custom_state_dir": str(self.custom_state_dir) if self.custom_state_dir else None,
        }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "StateStorageConfig":
        if not isinstance(data, dict):
            return cls()
        raw_custom = data.get("custom_state_dir")
        return cls(
            storage_mode=str(data.get("storage_mode", "lapo_data")),
            custom_state_dir=Path(raw_custom) if raw_custom else None,
        )


@dataclass
class McpConfig:
    """
    Persistent non-secret configuration for the built-in LAPO v1.6.0 MCP Server.
    Supports Multi-Workspace registration and per-workspace built-in/custom access rules.
    Auth tokens are NEVER stored here (only held in memory or LAPO_MCP_AUTH_TOKEN).
    """

    enabled: bool = False
    transport: str = "streamable-http"  # "stdio" | "streamable-http"
    bind_mode: str = "loopback"  # "loopback" | "lan" | "custom"
    host: str = "127.0.0.1"
    port: int = 8765
    path: str = "/mcp"
    allow_checks: bool = False
    stateless_http: bool = False
    local_owner_auto_admin: bool = True
    team_host_mode: bool = False
    auto_tls: bool = True
    behind_tls_proxy: bool = False
    team_llm_egress_policy: str = "local_only"
    team_invite_ttl_seconds: int = 900
    team_pull_mirror_enabled: bool = False
    allowed_hosts: List[str] = field(default_factory=list)
    allowed_origins: List[str] = field(default_factory=list)
    allowed_client_ips: List[str] = field(default_factory=list)
    default_rule: str = DEFAULT_MCP_RULE_NAME
    workspaces: List[McpWorkspaceEntry] = field(default_factory=list)
    custom_rules: Dict[str, McpRuleProfile] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.transport = str(self.transport or "streamable-http").strip().lower()
        if self.transport not in SUPPORTED_MCP_TRANSPORTS:
            raise ValueError(
                f"Invalid mcp.transport '{self.transport}'. Must be one of {SUPPORTED_MCP_TRANSPORTS}."
            )
        self.bind_mode = str(self.bind_mode or "loopback").strip().lower()
        if self.bind_mode not in SUPPORTED_MCP_BIND_MODES:
            raise ValueError(
                f"Invalid mcp.bind_mode '{self.bind_mode}'. Must be one of {SUPPORTED_MCP_BIND_MODES}."
            )
        self.host = str(self.host or "127.0.0.1").strip()
        if not self.host:
            self.host = "127.0.0.1"
        self.port = int(self.port)
        if not (1024 <= self.port <= 65535):
            raise ValueError("mcp.port must be an unprivileged TCP port between 1024 and 65535.")
        norm_path = str(self.path or "/mcp").strip()
        if not norm_path.startswith("/"):
            norm_path = "/" + norm_path
        self.path = norm_path
        self.allow_checks = bool(self.allow_checks)
        self.stateless_http = bool(self.stateless_http)
        self.local_owner_auto_admin = bool(self.local_owner_auto_admin)
        self.team_host_mode = bool(self.team_host_mode)
        self.auto_tls = bool(self.auto_tls)
        self.behind_tls_proxy = bool(self.behind_tls_proxy)
        egress = str(self.team_llm_egress_policy or "local_only").strip().lower()
        if egress not in ("local_only", "lan_private", "any"):
            egress = "local_only"
        self.team_llm_egress_policy = egress
        self.team_invite_ttl_seconds = max(60, min(int(self.team_invite_ttl_seconds or 900), 86400))
        self.team_pull_mirror_enabled = bool(self.team_pull_mirror_enabled)
        self.allowed_hosts = [str(x).strip() for x in (self.allowed_hosts or []) if str(x).strip()]
        self.allowed_origins = [str(x).strip() for x in (self.allowed_origins or []) if str(x).strip()]
        self.allowed_client_ips = [str(x).strip() for x in (self.allowed_client_ips or []) if str(x).strip()]

        # Normalize custom rules (never allow overwriting built-in preset names)
        norm_rules: Dict[str, McpRuleProfile] = {}
        for raw_key, raw_val in (self.custom_rules or {}).items():
            prof = raw_val if isinstance(raw_val, McpRuleProfile) else McpRuleProfile.from_dict(raw_val)
            key = normalize_identifier(raw_key or prof.name, fallback="custom_rule").lower()
            if key in BUILTIN_MCP_RULE_PRESETS:
                continue
            prof.name = key
            prof.builtin = False
            norm_rules[key] = prof
        self.custom_rules = norm_rules

        # Validate default rule
        self.default_rule = normalize_identifier(
            self.default_rule or DEFAULT_MCP_RULE_NAME, fallback=DEFAULT_MCP_RULE_NAME
        ).lower()
        resolve_rule_profile(self.default_rule, self.custom_rules)

        # Normalize and validate registered workspaces
        norm_ws: List[McpWorkspaceEntry] = []
        seen_aliases = set()
        default_seen = False
        for item in self.workspaces or []:
            entry = item if isinstance(item, McpWorkspaceEntry) else McpWorkspaceEntry.from_dict(item)
            if entry.alias in seen_aliases:
                raise ValueError(f"Duplicate MCP workspace alias '{entry.alias}'.")
            seen_aliases.add(entry.alias)
            resolve_rule_profile(entry.rule_name, self.custom_rules)
            if entry.is_default:
                if default_seen:
                    entry.is_default = False
                else:
                    default_seen = True
            norm_ws.append(entry)
        self.workspaces = norm_ws

    def all_rules(self) -> Dict[str, McpRuleProfile]:
        return list_all_rule_profiles(self.custom_rules)

    def resolve_rule(self, rule_name: str, *, fallback_read_only: bool = False) -> McpRuleProfile:
        return resolve_rule_profile(rule_name, self.custom_rules, fallback_read_only=fallback_read_only)

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "transport": self.transport,
            "bind_mode": self.bind_mode,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "allow_checks": self.allow_checks,
            "stateless_http": self.stateless_http,
            "local_owner_auto_admin": self.local_owner_auto_admin,
            "team_host_mode": self.team_host_mode,
            "auto_tls": self.auto_tls,
            "behind_tls_proxy": self.behind_tls_proxy,
            "team_llm_egress_policy": self.team_llm_egress_policy,
            "team_invite_ttl_seconds": self.team_invite_ttl_seconds,
            "team_pull_mirror_enabled": self.team_pull_mirror_enabled,
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_origins": list(self.allowed_origins),
            "allowed_client_ips": list(self.allowed_client_ips),
            "default_rule": self.default_rule,
            "workspaces": [w.to_dict() for w in self.workspaces],
            "custom_rules": {k: v.to_dict() for k, v in self.custom_rules.items()},
        }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "McpConfig":
        if not isinstance(data, dict):
            return cls()
        raw_rules = data.get("custom_rules")
        parsed_rules: Dict[str, McpRuleProfile] = {}
        if isinstance(raw_rules, dict):
            for k, v in raw_rules.items():
                try:
                    prof = v if isinstance(v, McpRuleProfile) else McpRuleProfile.from_dict(v)
                    parsed_rules[str(k)] = prof
                except Exception:
                    continue
        raw_ws = data.get("workspaces")
        parsed_ws: List[McpWorkspaceEntry] = []
        if isinstance(raw_ws, list):
            for item in raw_ws:
                try:
                    entry = item if isinstance(item, McpWorkspaceEntry) else McpWorkspaceEntry.from_dict(item)
                    parsed_ws.append(entry)
                except Exception:
                    continue
        raw_def_rule = str(data.get("default_rule") or DEFAULT_MCP_RULE_NAME)
        if raw_def_rule not in BUILTIN_MCP_RULE_PRESETS and raw_def_rule not in parsed_rules:
            raw_def_rule = DEFAULT_MCP_RULE_NAME
        return cls(
            enabled=bool(data.get("enabled", False)),
            transport=str(data.get("transport", "streamable-http")),
            bind_mode=str(data.get("bind_mode", "loopback")),
            host=str(data.get("host", "127.0.0.1")),
            port=int(data.get("port", 8765)),
            path=str(data.get("path", "/mcp")),
            allow_checks=bool(data.get("allow_checks", False)),
            stateless_http=bool(data.get("stateless_http", False)),
            local_owner_auto_admin=bool(data.get("local_owner_auto_admin", True)),
            team_host_mode=bool(data.get("team_host_mode", False)),
            auto_tls=bool(data.get("auto_tls", True)),
            behind_tls_proxy=bool(data.get("behind_tls_proxy", False)),
            team_llm_egress_policy=str(data.get("team_llm_egress_policy", "local_only")),
            team_invite_ttl_seconds=int(data.get("team_invite_ttl_seconds", 900)),
            team_pull_mirror_enabled=bool(data.get("team_pull_mirror_enabled", False)),
            allowed_hosts=list(data.get("allowed_hosts") or []),
            allowed_origins=list(data.get("allowed_origins") or []),
            allowed_client_ips=list(data.get("allowed_client_ips") or []),
            default_rule=raw_def_rule,
            workspaces=parsed_ws,
            custom_rules=parsed_rules,
        )


def sanitize_review_policy_dict(raw: Any) -> Optional[Dict[str, Any]]:
    """
    Deep-copy a `multi_agent_review` policy dict while stripping any accidental secret keys
    (e.g. `api_key`, `token`, `secret`, `password`) so exported configs and UserSettings stay secret-free.
    """
    if not isinstance(raw, dict):
        return None
    src = raw.get("multi_agent_review") if isinstance(raw.get("multi_agent_review"), dict) else raw
    if not isinstance(src, dict) or not src:
        return None
    forbidden_keys = {"api_key", "apikey", "secret", "token", "access_token", "password", "authorization"}

    def _clean(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {
                str(k): _clean(v)
                for k, v in obj.items()
                if str(k).strip().lower() not in forbidden_keys
            }
        if isinstance(obj, list):
            return [_clean(item) for item in obj]
        if isinstance(obj, (str, int, float, bool)) or obj is None:
            return obj
        return str(obj)

    cleaned = _clean(src)
    return cleaned if isinstance(cleaned, dict) and cleaned else None


@dataclass
class UserSettings:
    """
    User-wide preferences (UI theme, font, default endpoint/proxy, default terminal, backup,
    state storage, MCP & multi-agent review policies). Strictly separated from per-project settings
    and never persists secrets/API keys/tokens.
    """

    theme: str = "dark"
    font_size: int = 10
    ui_font_size: int = 10
    dark_gold_borders: bool = True
    last_api_url: str = DEFAULT_API_BASE_URL
    last_workspace: str = ""
    last_skills: str = ""
    last_primary_proxy: Optional[str] = None
    last_fallback_proxy: Optional[str] = None
    last_route_api_via_proxy: bool = False
    default_terminal: TerminalConfig = field(default_factory=TerminalConfig)
    default_backup: BackupConfig = field(default_factory=BackupConfig)
    default_laya: LayaConfig = field(default_factory=LayaConfig)
    default_state_storage: StateStorageConfig = field(default_factory=StateStorageConfig)
    default_mcp: McpConfig = field(default_factory=McpConfig)
    default_review_policy: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        self.theme = "light" if str(self.theme).strip().lower() == "light" else "dark"
        self.font_size = max(8, min(24, int(self.font_size)))
        self.ui_font_size = max(8, min(16, int(self.ui_font_size)))
        self.dark_gold_borders = bool(self.dark_gold_borders)
        self.last_api_url = normalize_api_base_url(self.last_api_url or DEFAULT_API_BASE_URL)
        self.last_workspace = str(self.last_workspace or "").strip()
        self.last_skills = str(self.last_skills or "").strip()
        self.last_primary_proxy = normalize_proxy_url(self.last_primary_proxy)
        self.last_fallback_proxy = normalize_proxy_url(self.last_fallback_proxy)
        self.last_route_api_via_proxy = bool(self.last_route_api_via_proxy)
        self.default_review_policy = sanitize_review_policy_dict(self.default_review_policy)

    def to_safe_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "schema_version": 1,
            "theme": self.theme,
            "font_size": self.font_size,
            "ui_font_size": self.ui_font_size,
            "dark_gold_borders": self.dark_gold_borders,
            "last_api_url": self.last_api_url,
            "last_workspace": self.last_workspace,
            "last_skills": self.last_skills,
            "last_primary_proxy": self.last_primary_proxy,
            "last_fallback_proxy": self.last_fallback_proxy,
            "last_route_api_via_proxy": self.last_route_api_via_proxy,
            "default_terminal": self.default_terminal.to_dict(),
            "default_backup": self.default_backup.to_dict(),
            "default_laya": self.default_laya.to_safe_dict(),
            "default_state_storage": self.default_state_storage.to_dict(),
            "default_mcp": self.default_mcp.to_safe_dict(),
        }
        clean_rev = sanitize_review_policy_dict(self.default_review_policy)
        if clean_rev:
            out["default_review_policy"] = clean_rev
        return out

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "UserSettings":
        if not isinstance(data, dict):
            return cls()
        # Defensive fallback for malformed saved files
        try:
            term = TerminalConfig.from_dict(data.get("default_terminal"))
        except ValueError:
            term = TerminalConfig()
        try:
            bkp = BackupConfig.from_dict(data.get("default_backup"))
        except ValueError:
            bkp = BackupConfig()
        try:
            laya = LayaConfig.from_dict(data.get("default_laya"))
        except ValueError:
            laya = LayaConfig()
        try:
            state_st = StateStorageConfig.from_dict(data.get("default_state_storage"))
        except ValueError:
            state_st = StateStorageConfig()
        try:
            mcp_cfg = McpConfig.from_dict(data.get("default_mcp"))
        except ValueError:
            mcp_cfg = McpConfig()
        return cls(
            theme=str(data.get("theme", "dark")),
            font_size=int(data.get("font_size", 10)),
            ui_font_size=int(data.get("ui_font_size", 10)),
            dark_gold_borders=bool(data.get("dark_gold_borders", True)),
            last_api_url=str(data.get("last_api_url") or DEFAULT_API_BASE_URL),
            last_workspace=str(data.get("last_workspace") or ""),
            last_skills=str(data.get("last_skills") or ""),
            last_primary_proxy=data.get("last_primary_proxy"),
            last_fallback_proxy=data.get("last_fallback_proxy"),
            last_route_api_via_proxy=bool(data.get("last_route_api_via_proxy", False)),
            default_terminal=term,
            default_backup=bkp,
            default_laya=laya,
            default_state_storage=state_st,
            default_mcp=mcp_cfg,
            default_review_policy=sanitize_review_policy_dict(data.get("default_review_policy")),
        )


def load_user_settings(path: Optional[Path] = None) -> UserSettings:
    """
    Load global UserSettings. If the new settings file does not exist yet,
    migrates cleanly from legacy `~/.lapo_ui_prefs.json` when available.
    """
    target = path or get_user_settings_path()
    raw = read_json_safe(target)
    if isinstance(raw, dict):
        return UserSettings.from_dict(raw)

    if path is None and LEGACY_UI_PREFS_FILE.is_file():
        legacy = read_json_safe(LEGACY_UI_PREFS_FILE)
        if isinstance(legacy, dict):
            return UserSettings.from_dict(legacy)

    return UserSettings()


def save_user_settings(settings: UserSettings, path: Optional[Path] = None) -> Path:
    """Atomically save global UserSettings without persisting secrets or API keys."""
    target = path or get_user_settings_path()
    safe = {
        k: v
        for k, v in settings.to_safe_dict().items()
        if "key" not in k.lower() and "secret" not in k.lower() and "token" not in k.lower()
    }
    atomic_write_json(target, safe)
    return target


@dataclass
class RuntimeConfig:
    """Complete dynamic project configuration shared by CLI and Desktop GUI."""

    workspace_dir: Path
    api_base_url: str = DEFAULT_API_BASE_URL
    api_key: str = DEFAULT_API_KEY
    model_name: str = ""
    skills_dir: Optional[Path] = None

    # Context & compaction parameters
    context_setting: ContextSetting = "auto"
    compaction_threshold_pct: float = 0.75
    min_no_compact_pct: float = 0.50
    hard_force_pct: float = 0.85
    max_gen_tokens: int = 32768
    max_tool_output_chars: int = 32000

    # HotRod v1.1.0 history hygiene, watchdog, compaction & telemetry controls
    strip_history_reasoning: bool = True
    compact_history_file_writes: bool = True
    write_compaction_min_chars: int = 4000
    thought_watchdog_enabled: bool = True
    thought_watchdog_max_chars: int = 32000
    max_compaction_summary_chars: int = 4000
    inject_ast_map_on_compaction: bool = True
    strata_telemetry_enabled: bool = True

    # Autonomous execution controls & execution budget caps
    unattended_auto_verify: bool = True
    auto_install_deps: bool = True
    max_turns: int = 5000
    max_elapsed_seconds: Optional[float] = None
    max_errors: Optional[int] = None
    max_same_file_edits: Optional[int] = 4
    max_read_probe_streak: Optional[int] = 6
    large_file_rewrite_guard_enabled: bool = True
    large_file_rewrite_min_bytes: int = 15360
    large_file_rewrite_min_lines: int = 300
    auto_restore_locked_on_terminal: bool = True

    # v1.6.4 Vision resize & Executor Request controls
    vision_max_image_dim: int = 1280  # 0 = original (no dimension cap), or 256..2048 px
    vision_jpeg_quality: int = 85  # 40..95
    executor_request_policy: str = "manual_approval"  # "manual_approval" | "auto_reject_ignorable"

    # Inference & resilience parameters
    temperature: float = 0.15
    seed: Optional[int] = None
    reasoning_effort: Optional[str] = None
    reasoning_budget_tokens: Optional[int] = None
    qwen4_sampling_profile: bool = False
    sampling_overrides: Optional[Dict[str, Any]] = None
    strata_qwen4_effort_opt_in: bool = False
    tool_protocol: str = "auto"  # "auto" | "native" | "text"
    connect_timeout_s: int = 30
    read_timeout_s: int = 5400  # 90 minutes for heavy MoE SSD expert loading
    max_api_retries: int = 5
    retry_backoff_s: int = 20

    # Proxy & network routing (used for subprocesses/internet & optionally for API calls)
    primary_proxy: Optional[str] = None
    fallback_proxy: Optional[str] = None
    route_api_via_proxy: bool = False

    # Execution safety & verification allowlist
    allowed_commands: List[str] = field(default_factory=list)
    max_file_size_bytes: int = 5 * 1024 * 1024  # 5 MB
    live_request_poll_s: float = 1.0

    # v1.3.0+ structured Terminal, Backup/Rollback, Laya & v1.6.0 State/MCP policies
    terminal: TerminalConfig = field(default_factory=TerminalConfig)
    backup: BackupConfig = field(default_factory=BackupConfig)
    laya: LayaConfig = field(default_factory=LayaConfig)
    state_storage: StateStorageConfig = field(default_factory=StateStorageConfig)
    mcp: McpConfig = field(default_factory=McpConfig)

    def __post_init__(self) -> None:
        self.workspace_dir = Path(self.workspace_dir).expanduser().resolve()
        if self.skills_dir is not None and str(self.skills_dir).strip():
            self.skills_dir = Path(self.skills_dir).expanduser().resolve()
        else:
            self.skills_dir = None

        self.api_base_url = normalize_api_base_url(self.api_base_url)
        self.context_setting = parse_context_size(self.context_setting)
        self.reasoning_effort = normalize_reasoning_effort(self.reasoning_effort)
        self.reasoning_budget_tokens = normalize_reasoning_budget_tokens(self.reasoning_budget_tokens)
        self.qwen4_sampling_profile = bool(self.qwen4_sampling_profile)
        self.sampling_overrides = normalize_sampling_overrides(self.sampling_overrides)
        self.strata_qwen4_effort_opt_in = bool(self.strata_qwen4_effort_opt_in)
        self.primary_proxy = normalize_proxy_url(self.primary_proxy)
        self.fallback_proxy = normalize_proxy_url(self.fallback_proxy)

        if isinstance(self.terminal, dict):
            self.terminal = TerminalConfig.from_dict(self.terminal)
        if isinstance(self.backup, dict):
            self.backup = BackupConfig.from_dict(self.backup)
        if isinstance(self.laya, dict):
            self.laya = LayaConfig.from_dict(self.laya)
        if isinstance(self.state_storage, dict):
            self.state_storage = StateStorageConfig.from_dict(self.state_storage)
        if isinstance(self.mcp, dict):
            self.mcp = McpConfig.from_dict(self.mcp)

        # Enforce strict boundary between State Root and Workspace Root
        self.state_storage.validate_against_workspace(self.workspace_dir)

        # Keep legacy boolean flag synchronized with structured terminal.locked_file_policy
        if not self.auto_restore_locked_on_terminal and self.terminal.locked_file_policy == "auto_restore":
            self.terminal.locked_file_policy = "warn_only"
        elif self.terminal.locked_file_policy != "auto_restore":
            self.auto_restore_locked_on_terminal = False

        if self.tool_protocol not in SUPPORTED_TOOL_PROTOCOLS:
            raise ValueError(
                f"Invalid tool_protocol '{self.tool_protocol}'. Must be one of {SUPPORTED_TOOL_PROTOCOLS}."
            )
        if not (0.25 <= self.compaction_threshold_pct <= 0.95):
            raise ValueError("compaction_threshold_pct must be between 0.25 and 0.95.")
        if self.max_gen_tokens < 512:
            raise ValueError("max_gen_tokens must be at least 512.")
        if self.read_timeout_s < 10:
            raise ValueError("read_timeout_s must be at least 10 seconds.")
        self.write_compaction_min_chars = int(self.write_compaction_min_chars)
        if self.write_compaction_min_chars < 0:
            raise ValueError("write_compaction_min_chars must be >= 0.")
        if self.thought_watchdog_max_chars < 0:
            raise ValueError("thought_watchdog_max_chars must be >= 0.")
        if self.max_compaction_summary_chars < 500:
            raise ValueError("max_compaction_summary_chars must be at least 500.")
        if self.max_turns < 1:
            raise ValueError("max_turns must be at least 1.")
        if self.max_elapsed_seconds is not None and float(self.max_elapsed_seconds) <= 0:
            raise ValueError("max_elapsed_seconds must be positive when set.")
        if self.max_errors is not None and int(self.max_errors) < 1:
            raise ValueError("max_errors must be at least 1 when set.")
        if self.max_same_file_edits is not None and int(self.max_same_file_edits) < 0:
            raise ValueError("max_same_file_edits must be >= 0 (use 0 or None to disable).")
        if self.max_read_probe_streak is not None and int(self.max_read_probe_streak) < 0:
            raise ValueError("max_read_probe_streak must be >= 0 (use 0 or None to disable).")
        self.large_file_rewrite_guard_enabled = bool(self.large_file_rewrite_guard_enabled)
        self.large_file_rewrite_min_bytes = int(self.large_file_rewrite_min_bytes)
        self.large_file_rewrite_min_lines = int(self.large_file_rewrite_min_lines)
        if self.large_file_rewrite_min_bytes < 0:
            raise ValueError("large_file_rewrite_min_bytes must be >= 0.")
        if self.large_file_rewrite_min_lines < 0:
            raise ValueError("large_file_rewrite_min_lines must be >= 0.")
        from lapo.core.multimodal import normalize_vision_jpeg_quality, normalize_vision_max_dim

        self.vision_max_image_dim = normalize_vision_max_dim(self.vision_max_image_dim)
        self.vision_jpeg_quality = normalize_vision_jpeg_quality(self.vision_jpeg_quality)
        self.executor_request_policy = str(self.executor_request_policy or "manual_approval").strip().lower()
        if self.executor_request_policy not in SUPPORTED_EXECUTOR_REQUEST_POLICIES:
            raise ValueError(
                f"Invalid executor_request_policy '{self.executor_request_policy}'. "
                f"Must be one of {SUPPORTED_EXECUTOR_REQUEST_POLICIES}."
            )
        if isinstance(self.seed, bool):
            raise ValueError("seed must be an integer or None (not bool).")
        if self.seed is not None:
            if isinstance(self.seed, str):
                s_seed = self.seed.strip()
                self.seed = int(s_seed) if s_seed else None
            else:
                self.seed = int(self.seed)

    @property
    def server_url(self) -> str:
        return derive_server_root_url(self.api_base_url)

    @property
    def orchestrator_dir(self) -> Path:
        return self.state_storage.resolve_state_root(self.workspace_dir)

    @property
    def workspace_meta_file(self) -> Path:
        return self.orchestrator_dir / "workspace_meta.json"

    @property
    def project_settings_file(self) -> Path:
        return self.orchestrator_dir / "project_settings.json"

    @property
    def state_file(self) -> Path:
        return self.orchestrator_dir / "state.json"

    @property
    def journal_file(self) -> Path:
        return self.orchestrator_dir / "journal.json"

    @property
    def plan_file(self) -> Path:
        return self.orchestrator_dir / "phase_execution_plan.json"

    @property
    def locks_file(self) -> Path:
        return self.orchestrator_dir / "locks.json"

    @property
    def pending_requests_file(self) -> Path:
        return self.orchestrator_dir / "pending_requests.json"

    @property
    def repair_queue_file(self) -> Path:
        return self.orchestrator_dir / "repair_queue.json"

    @property
    def executor_requests_file(self) -> Path:
        return self.orchestrator_dir / "executor_requests.json"

    @property
    def usage_file(self) -> Path:
        return self.orchestrator_dir / "usage.json"

    @property
    def backups_dir(self) -> Path:
        """Per-file workspace backups used by WorkspaceTools and Shrink Guard."""
        return self.orchestrator_dir / "backups"

    @property
    def snapshot_backups_root(self) -> Path:
        """Root directory for Phase Milestones and Periodic Snapshots."""
        return self.backup.resolve_backup_root(self.workspace_dir)

    @property
    def requests_audit_dir(self) -> Path:
        return self.orchestrator_dir / "requests"

    @property
    def reports_dir(self) -> Path:
        return self.orchestrator_dir / "reports"

    @property
    def logs_dir(self) -> Path:
        return self.orchestrator_dir / "logs"

    def ensure_orchestrator_dirs(self) -> None:
        self.state_storage.validate_against_workspace(self.workspace_dir)
        for d in (
            self.workspace_dir,
            self.orchestrator_dir,
            self.backups_dir,
            self.requests_audit_dir,
            self.reports_dir,
            self.logs_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        atomic_write_json(
            self.workspace_meta_file,
            {
                "schema_version": 1,
                "project_id": compute_workspace_project_id(self.workspace_dir),
                "workspace_dir": str(self.workspace_dir),
                "state_dir": str(self.orchestrator_dir),
                "storage_mode": self.state_storage.storage_mode,
                "updated_utc": datetime.now(timezone.utc).isoformat(),
            },
        )

    def save_project_settings(self) -> Path:
        """Persist per-project configuration (without secrets) into `<state_root>/project_settings.json`."""
        self.orchestrator_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.project_settings_file, self.to_safe_dict())
        return self.project_settings_file

    @staticmethod
    def load_project_settings(
        workspace_dir: Path,
        state_storage: Optional[StateStorageConfig] = None,
    ) -> Optional[Dict[str, Any]]:
        """Read saved `project_settings.json` from resolved State Root, falling back to legacy `.orchestrator`."""
        ws = Path(workspace_dir).expanduser().resolve()
        candidates: List[Path] = []
        if state_storage is not None:
            candidates.append(state_storage.resolve_state_root(ws) / "project_settings.json")
        else:
            candidates.append(
                get_lapo_data_dir() / "state" / compute_workspace_project_id(ws) / "project_settings.json"
            )
            candidates.append(ws / ".orchestrator" / "project_settings.json")
        for path in candidates:
            raw = read_json_safe(path)
            if isinstance(raw, dict):
                return raw
        return None

    def to_safe_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "workspace_dir": str(self.workspace_dir),
            "skills_dir": str(self.skills_dir) if self.skills_dir else None,
            "api_base_url": _sanitize_export_url(self.api_base_url),
            "model_name": self.model_name,
            "context_setting": self.context_setting,
            "compaction_threshold_pct": self.compaction_threshold_pct,
            "min_no_compact_pct": self.min_no_compact_pct,
            "hard_force_pct": self.hard_force_pct,
            "max_gen_tokens": self.max_gen_tokens,
            "strip_history_reasoning": self.strip_history_reasoning,
            "compact_history_file_writes": self.compact_history_file_writes,
            "write_compaction_min_chars": self.write_compaction_min_chars,
            "thought_watchdog_enabled": self.thought_watchdog_enabled,
            "thought_watchdog_max_chars": self.thought_watchdog_max_chars,
            "max_compaction_summary_chars": self.max_compaction_summary_chars,
            "inject_ast_map_on_compaction": self.inject_ast_map_on_compaction,
            "strata_telemetry_enabled": self.strata_telemetry_enabled,
            "unattended_auto_verify": self.unattended_auto_verify,
            "auto_install_deps": self.auto_install_deps,
            "max_turns": self.max_turns,
            "max_elapsed_seconds": self.max_elapsed_seconds,
            "max_errors": self.max_errors,
            "max_same_file_edits": self.max_same_file_edits,
            "max_read_probe_streak": self.max_read_probe_streak,
            "large_file_rewrite_guard_enabled": self.large_file_rewrite_guard_enabled,
            "large_file_rewrite_min_bytes": self.large_file_rewrite_min_bytes,
            "large_file_rewrite_min_lines": self.large_file_rewrite_min_lines,
            "auto_restore_locked_on_terminal": self.auto_restore_locked_on_terminal,
            "vision_max_image_dim": self.vision_max_image_dim,
            "vision_jpeg_quality": self.vision_jpeg_quality,
            "executor_request_policy": self.executor_request_policy,
            "temperature": self.temperature,
            "seed": self.seed,
            "reasoning_effort": self.reasoning_effort,
            "reasoning_budget_tokens": self.reasoning_budget_tokens,
            "tool_protocol": self.tool_protocol,
            "connect_timeout_s": self.connect_timeout_s,
            "read_timeout_s": self.read_timeout_s,
            "max_api_retries": self.max_api_retries,
            "retry_backoff_s": self.retry_backoff_s,
            "primary_proxy": _sanitize_export_url(self.primary_proxy),
            "fallback_proxy": _sanitize_export_url(self.fallback_proxy),
            "route_api_via_proxy": self.route_api_via_proxy,
            "allowed_commands": list(self.allowed_commands),
            "terminal": self.terminal.to_dict(),
            "backup": self.backup.to_dict(),
            "state_storage": self.state_storage.to_dict(),
            "mcp": self.mcp.to_safe_dict(),
        }
        # Only emit opt-in Qwen4 compatibility fields when explicitly enabled/configured
        # so existing configurations with no Qwen4 override serialize identically.
        if self.qwen4_sampling_profile:
            out["qwen4_sampling_profile"] = True
        if self.sampling_overrides:
            out["sampling_overrides"] = dict(self.sampling_overrides)
        if self.strata_qwen4_effort_opt_in:
            out["strata_qwen4_effort_opt_in"] = True
        if self.laya.is_configured():
            out["laya"] = self.laya.to_safe_dict()
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any], api_key_override: Optional[str] = None) -> "RuntimeConfig":
        ws = data.get("workspace_dir") or data.get("workspace")
        if not ws:
            raise ValueError("Configuration missing required field 'workspace_dir'.")

        skills = data.get("skills_dir") or data.get("skills")
        api_key = (
            api_key_override
            or data.get("api_key")
            or os.environ.get("LAPO_API_KEY")
            or os.environ.get("STRATA_API_KEY")
            or DEFAULT_API_KEY
        )

        term_raw = data.get("terminal")
        terminal = (
            term_raw
            if isinstance(term_raw, TerminalConfig)
            else TerminalConfig.from_dict(term_raw if isinstance(term_raw, dict) else None)
        )
        if "auto_restore_locked_on_terminal" in data:
            auto_restore = bool(data["auto_restore_locked_on_terminal"])
            if not auto_restore and not (isinstance(term_raw, dict) and "locked_file_policy" in term_raw):
                terminal.locked_file_policy = "warn_only"
        else:
            auto_restore = terminal.locked_file_policy == "auto_restore"

        backup_raw = data.get("backup")
        backup = (
            backup_raw
            if isinstance(backup_raw, BackupConfig)
            else BackupConfig.from_dict(backup_raw if isinstance(backup_raw, dict) else None)
        )
        laya_raw = data.get("laya")
        laya_cfg = (
            laya_raw
            if isinstance(laya_raw, LayaConfig)
            else LayaConfig.from_dict(laya_raw if isinstance(laya_raw, dict) else None)
        )
        state_raw = data.get("state_storage")
        state_cfg = (
            state_raw
            if isinstance(state_raw, StateStorageConfig)
            else StateStorageConfig.from_dict(state_raw if isinstance(state_raw, dict) else None)
        )
        mcp_raw = data.get("mcp")
        mcp_cfg = (
            mcp_raw
            if isinstance(mcp_raw, McpConfig)
            else McpConfig.from_dict(mcp_raw if isinstance(mcp_raw, dict) else None)
        )

        return cls(
            workspace_dir=Path(ws),
            skills_dir=Path(skills) if skills else None,
            api_base_url=data.get("api_base_url")
            or os.environ.get("STRATA_BASE_URL")
            or DEFAULT_API_BASE_URL,
            api_key=api_key,
            model_name=data.get("model_name") or data.get("model") or "",
            context_setting=data.get("context_setting", "auto"),
            compaction_threshold_pct=float(data.get("compaction_threshold_pct", 0.75)),
            min_no_compact_pct=float(data.get("min_no_compact_pct", 0.50)),
            hard_force_pct=float(data.get("hard_force_pct", 0.85)),
            max_gen_tokens=int(data.get("max_gen_tokens", 32768)),
            max_tool_output_chars=int(data.get("max_tool_output_chars", 32000)),
            strip_history_reasoning=bool(data.get("strip_history_reasoning", True)),
            compact_history_file_writes=bool(data.get("compact_history_file_writes", True)),
            write_compaction_min_chars=int(data.get("write_compaction_min_chars", 4000)),
            thought_watchdog_enabled=bool(data.get("thought_watchdog_enabled", True)),
            thought_watchdog_max_chars=int(data.get("thought_watchdog_max_chars", 32000)),
            max_compaction_summary_chars=int(data.get("max_compaction_summary_chars", 4000)),
            inject_ast_map_on_compaction=bool(data.get("inject_ast_map_on_compaction", True)),
            strata_telemetry_enabled=bool(data.get("strata_telemetry_enabled", True)),
            unattended_auto_verify=bool(data.get("unattended_auto_verify", True)),
            auto_install_deps=bool(data.get("auto_install_deps", True)),
            max_turns=int(data.get("max_turns", 5000)),
            max_elapsed_seconds=(
                float(data["max_elapsed_seconds"]) if data.get("max_elapsed_seconds") is not None else None
            ),
            max_errors=(int(data["max_errors"]) if data.get("max_errors") is not None else None),
            max_same_file_edits=(
                int(data["max_same_file_edits"])
                if "max_same_file_edits" in data and data["max_same_file_edits"] is not None
                else (None if "max_same_file_edits" in data else 4)
            ),
            max_read_probe_streak=(
                int(data["max_read_probe_streak"])
                if "max_read_probe_streak" in data and data["max_read_probe_streak"] is not None
                else (None if "max_read_probe_streak" in data else 6)
            ),
            large_file_rewrite_guard_enabled=bool(data.get("large_file_rewrite_guard_enabled", True)),
            large_file_rewrite_min_bytes=int(data.get("large_file_rewrite_min_bytes", 15360)),
            large_file_rewrite_min_lines=int(data.get("large_file_rewrite_min_lines", 300)),
            auto_restore_locked_on_terminal=auto_restore,
            vision_max_image_dim=int(data.get("vision_max_image_dim", 1280)),
            vision_jpeg_quality=int(data.get("vision_jpeg_quality", 85)),
            executor_request_policy=str(data.get("executor_request_policy", "manual_approval")),
            temperature=float(data.get("temperature", 0.15)),
            seed=data.get("seed"),
            reasoning_effort=data.get("reasoning_effort"),
            reasoning_budget_tokens=data.get("reasoning_budget_tokens"),
            qwen4_sampling_profile=bool(data.get("qwen4_sampling_profile", False)),
            sampling_overrides=data.get("sampling_overrides"),
            strata_qwen4_effort_opt_in=bool(data.get("strata_qwen4_effort_opt_in", False)),
            tool_protocol=str(data.get("tool_protocol", "auto")),
            connect_timeout_s=int(data.get("connect_timeout_s", 30)),
            read_timeout_s=int(data.get("read_timeout_s", 5400)),
            max_api_retries=int(data.get("max_api_retries", 5)),
            retry_backoff_s=int(data.get("retry_backoff_s", 20)),
            primary_proxy=data.get("primary_proxy"),
            fallback_proxy=data.get("fallback_proxy"),
            route_api_via_proxy=bool(data.get("route_api_via_proxy", False)),
            allowed_commands=list(data.get("allowed_commands", [])),
            max_file_size_bytes=int(data.get("max_file_size_bytes", 5 * 1024 * 1024)),
            live_request_poll_s=float(data.get("live_request_poll_s", 1.0)),
            terminal=terminal,
            backup=backup,
            laya=laya_cfg,
            state_storage=state_cfg,
            mcp=mcp_cfg,
        )