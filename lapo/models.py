"""Shared typed data models and atomic JSON persistence helpers."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


_TRANSIENT_WINERRORS = {5, 32}


def _is_transient_replace_error(err: OSError) -> bool:
    if isinstance(err, PermissionError):
        return True
    return getattr(err, "winerror", None) in _TRANSIENT_WINERRORS


def atomic_write_text(
    path: Path,
    text: str,
    *,
    max_retries: int = 6,
    retry_delay_s: float = 0.05,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    unique_tag = f"{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
    tmp_path = path.parent / f"{path.name}.{unique_tag}.tmp"
    try:
        # Preserve the exact UTF-8 bytes across platforms. On Windows, the default
        # newline=None translation would otherwise rewrite LF as CRLF and invalidate
        # SHA-256 hashes for committed source snapshots.
        with tmp_path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        attempts = max(1, int(max_retries))
        for attempt in range(attempts):
            try:
                os.replace(tmp_path, path)
                return
            except OSError as err:
                if attempt + 1 >= attempts or not _is_transient_replace_error(err):
                    raise
                time.sleep(retry_delay_s * (attempt + 1))
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, data: Any) -> None:
    serialized = json.dumps(data, indent=2, ensure_ascii=False)
    atomic_write_text(path, serialized)


def read_json_safe(path: Path, default: Any = None) -> Any:
    if not path.is_file() or path.stat().st_size == 0:
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return default


class ModelAvailability(str, Enum):
    ACTIVE = "active"
    INSTALLED_NOT_LOADED = "installed_not_loaded"
    API_ONLY = "api_only"


@dataclass
class ModelInfo:
    id: str
    availability: ModelAvailability
    context_length: Optional[int] = None
    source: str = "api"
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def display_label(self) -> str:
        tag_map = {
            ModelAvailability.ACTIVE: "[ACTIVE]",
            ModelAvailability.INSTALLED_NOT_LOADED: "[INSTALLED - NOT LOADED]",
            ModelAvailability.API_ONLY: "[API ONLY]",
        }
        ctx = f" ({self.context_length // 1024}K)" if self.context_length else ""
        return f"{tag_map[self.availability]} {self.id}{ctx}"


SUPPORTED_PHASE_MODES = ("implement", "audit", "verify")
SUPPORTED_REASONING_EFFORTS: Tuple[str, ...] = ("none", "low", "medium", "high", "xhigh")
CAPABILITY_SUPPORTED = "supported"
CAPABILITY_UNSUPPORTED = "unsupported"
CAPABILITY_UNKNOWN = "unknown"
CAPABILITY_METHOD_PROVIDER_DECLARED = "provider_declared"
CAPABILITY_METHOD_DETECTED = "detected"
CAPABILITY_METHOD_VERIFIED = "verified"
CAPABILITY_METHOD_RUNTIME_REJECTED = "runtime_rejected"
CAPABILITY_METHOD_UNKNOWN = "unknown"
CAPABILITY_METHOD_NOT_TESTED = "not_tested"
CLI_AVAILABLE = "available"
CLI_UNAVAILABLE = "unavailable"
DEFAULT_CAPABILITY_KEYS: Tuple[str, ...] = (
    "chat_completions",
    "tool_calls",
    "vision",
    "reasoning_effort",
    "reasoning_budget",
    "drafting",
    "loop",
    "loop_per_request",
    "batch",
    "metrics_json",
    "model_scan_cli",
)
def normalize_reasoning_effort(raw: Any) -> Optional[str]:
    """Validate reasoning_effort; None/""/"inherit" collapse to None (never sent to HTTP)."""
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, str):
        raise ValueError(
            f"Invalid reasoning_effort {raw!r}. Must be one of {SUPPORTED_REASONING_EFFORTS} or 'inherit'/None."
        )
    cleaned = raw.strip().lower()
    if not cleaned or cleaned == "inherit":
        return None
    if cleaned not in SUPPORTED_REASONING_EFFORTS:
        raise ValueError(
            f"Invalid reasoning_effort {raw!r}. Must be one of {SUPPORTED_REASONING_EFFORTS} or 'inherit'/None."
        )
    return cleaned
def normalize_reasoning_budget_tokens(raw: Any) -> Optional[int]:
    """Validate reasoning_budget_tokens; accepts None or non-negative int (0 stays explicit 0)."""
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(
            f"Invalid reasoning_budget_tokens {raw!r}. Must be None or a non-negative integer."
        )
    if raw < 0:
        raise ValueError(f"Invalid reasoning_budget_tokens {raw!r}. Must be >= 0.")
    return raw
def resolve_reasoning_policy(
    *,
    global_effort: Optional[str] = None,
    global_budget_tokens: Optional[int] = None,
    phase_effort: Optional[str] = None,
    phase_budget_tokens: Optional[int] = None,
) -> Tuple[Optional[str], Optional[int]]:
    """Resolve effective (reasoning_effort, reasoning_budget_tokens); explicit phase overrides global."""
    g_eff = normalize_reasoning_effort(global_effort)
    g_bud = normalize_reasoning_budget_tokens(global_budget_tokens)
    p_eff = normalize_reasoning_effort(phase_effort)
    p_bud = normalize_reasoning_budget_tokens(phase_budget_tokens)
    return (
        p_eff if p_eff is not None else g_eff,
        p_bud if p_bud is not None else g_bud,
    )
def default_capabilities_map() -> Dict[str, str]:
    return {k: CAPABILITY_UNKNOWN for k in DEFAULT_CAPABILITY_KEYS}
@dataclass
class RuntimeCapabilities:
    """Normalized tri-state capability summary for the connected inference runtime."""
    provider: str = "unknown"
    model_id: str = ""
    engine_family: str = "unknown"
    model_source: str = "unknown"
    backend: str = "unknown"
    capabilities: Dict[str, str] = field(default_factory=default_capabilities_map)
    capability_sources: Dict[str, str] = field(default_factory=dict)
    capability_methods: Dict[str, str] = field(default_factory=dict)
    raw_metadata: Dict[str, Any] = field(default_factory=dict)
    def set_capability(
        self,
        key: str,
        state: str,
        source: Optional[str] = None,
        method: Optional[str] = None,
    ) -> None:
        self.capabilities[key] = state
        if source:
            self.capability_sources[key] = source
        if method:
            self.capability_methods[key] = method
    def get_capability(self, key: str) -> str:
        return self.capabilities.get(key, CAPABILITY_UNKNOWN)
    def get_capability_method(self, key: str) -> str:
        return self.capability_methods.get(key, CAPABILITY_METHOD_UNKNOWN)
    def to_dict(self, *, include_raw: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "provider": self.provider,
            "model_id": self.model_id,
            "engine_family": self.engine_family,
            "model_source": self.model_source,
            "backend": self.backend,
            "capabilities": dict(self.capabilities),
            "capability_sources": dict(self.capability_sources),
        }
        if self.capability_methods:
            payload["capability_methods"] = dict(self.capability_methods)
        if include_raw:
            payload["raw_metadata"] = dict(self.raw_metadata)
        return payload
    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "RuntimeCapabilities":
        if not isinstance(data, dict):
            return cls()
        caps = default_capabilities_map()
        raw_caps = data.get("capabilities")
        if isinstance(raw_caps, dict):
            for k, v in raw_caps.items():
                caps[str(k)] = str(v)
        sources = data.get("capability_sources")
        methods = data.get("capability_methods")
        raw_meta = data.get("raw_metadata")
        return cls(
            provider=str(data.get("provider") or "unknown"),
            model_id=str(data.get("model_id") or ""),
            engine_family=str(data.get("engine_family") or "unknown"),
            model_source=str(data.get("model_source") or "unknown"),
            backend=str(data.get("backend") or "unknown"),
            capabilities=caps,
            capability_sources=dict(sources) if isinstance(sources, dict) else {},
            capability_methods=dict(methods) if isinstance(methods, dict) else {},
            raw_metadata=dict(raw_meta) if isinstance(raw_meta, dict) else {},
        )


class PhaseStatus(str, Enum):
    PENDING = "pending"
    ACTIVE = "active"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class PhaseDefinition:
    id: int
    name: str
    prompt: str
    verification_commands: List[str] = field(default_factory=list)
    phase_mode: str = "implement"
    report_paths: List[str] = field(default_factory=list)
    status: str = PhaseStatus.PENDING.value
    created_or_modified_files: List[str] = field(default_factory=list)
    locked_outputs: List[str] = field(default_factory=list)
    declared_dependencies: Dict[str, List[str]] = field(default_factory=dict)
    verification_history: List[Dict[str, Any]] = field(default_factory=list)
    reasoning_effort: Optional[str] = None
    reasoning_budget_tokens: Optional[int] = None
    summary: str = ""
    completed_at: Optional[str] = None
    def __post_init__(self) -> None:
        self.reasoning_effort = normalize_reasoning_effort(self.reasoning_effort)
        self.reasoning_budget_tokens = normalize_reasoning_budget_tokens(self.reasoning_budget_tokens)
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PhaseDefinition":
        return cls(
            id=int(data["id"]),
            name=str(data["name"]),
            prompt=str(data["prompt"]),
            verification_commands=list(data.get("verification_commands", [])),
            phase_mode=str(data.get("phase_mode") or "implement").strip().lower(),
            report_paths=[str(p).strip().replace("\\", "/") for p in data.get("report_paths", []) if str(p).strip()],
            status=str(data.get("status", PhaseStatus.PENDING.value)),
            created_or_modified_files=list(data.get("created_or_modified_files", [])),
            locked_outputs=list(data.get("locked_outputs", [])),
            declared_dependencies=dict(data.get("declared_dependencies", {})),
            verification_history=list(data.get("verification_history", [])),
            reasoning_effort=data.get("reasoning_effort"),
            reasoning_budget_tokens=data.get("reasoning_budget_tokens"),
            summary=str(data.get("summary", "")),
            completed_at=data.get("completed_at"),
        )


@dataclass
class PhasePlan:
    plan_id: str
    workspace: str
    phases: List[PhaseDefinition]
    active_phase_id: int
    completed_phase_ids: List[int] = field(default_factory=list)
    protocol: str = "LAPO_PHASE_EXECUTION_PROTOCOL"
    protocol_version: int = 1
    transition_authority: str = "ORCHESTRATOR_ONLY"
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def get_phase(self, phase_id: int) -> Optional[PhaseDefinition]:
        for phase in self.phases:
            if phase.id == phase_id:
                return phase
        return None

    @property
    def active_phase(self) -> Optional[PhaseDefinition]:
        return self.get_phase(self.active_phase_id)

    @property
    def is_finished(self) -> bool:
        return len(self.completed_phase_ids) >= len(self.phases) and len(self.phases) > 0

    def to_manifest_dict(self) -> Dict[str, Any]:
        active = self.active_phase
        phase_entries = []
        for p in self.phases:
            entry = p.to_dict()
            entry["is_active"] = (p.id == self.active_phase_id) and (p.id not in self.completed_phase_ids)
            entry["is_completed"] = p.id in self.completed_phase_ids
            entry["is_future"] = (not entry["is_active"]) and (not entry["is_completed"])
            phase_entries.append(entry)

        return {
            "protocol": self.protocol,
            "protocol_version": self.protocol_version,
            "plan_id": self.plan_id,
            "workspace": self.workspace,
            "phase_count": len(self.phases),
            "active_phase_id": self.active_phase_id,
            "active_phase_name": active.name if active else "",
            "completed_phase_ids": list(self.completed_phase_ids),
            "transition_authority": self.transition_authority,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "phases": phase_entries,
        }

    @classmethod
    def from_manifest_dict(cls, data: Dict[str, Any]) -> "PhasePlan":
        phases = [PhaseDefinition.from_dict(item) for item in data.get("phases", [])]
        return cls(
            plan_id=str(data["plan_id"]),
            workspace=str(data["workspace"]),
            phases=phases,
            active_phase_id=int(data["active_phase_id"]),
            completed_phase_ids=[int(i) for i in data.get("completed_phase_ids", [])],
            protocol=str(data.get("protocol", "LAPO_PHASE_EXECUTION_PROTOCOL")),
            protocol_version=int(data.get("protocol_version", 1)),
            transition_authority=str(data.get("transition_authority", "ORCHESTRATOR_ONLY")),
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
        )


@dataclass
class LockedFileEntry:
    path: str
    sha256: str
    size: int
    owner_phase_id: int
    verification_status: str = "passed"
    dependents: List[str] = field(default_factory=list)
    locked_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LockedFileEntry":
        return cls(
            path=str(data["path"]),
            sha256=str(data["sha256"]),
            size=int(data["size"]),
            owner_phase_id=int(data["owner_phase_id"]),
            verification_status=str(data.get("verification_status", "passed")),
            dependents=list(data.get("dependents", [])),
            locked_at=str(data.get("locked_at", utc_now_iso())),
        )


@dataclass
class RepairObligation:
    path: str
    owner_phase_id: int
    unlocked_at: str = field(default_factory=utc_now_iso)
    reason: str = "User authorized repair"
    reread_in_session: bool = False
    modified: bool = False
    reverified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RepairObligation":
        return cls(
            path=str(data["path"]),
            owner_phase_id=int(data["owner_phase_id"]),
            unlocked_at=str(data.get("unlocked_at", utc_now_iso())),
            reason=str(data.get("reason", "User authorized repair")),
            reread_in_session=bool(data.get("reread_in_session", False)),
            modified=bool(data.get("modified", False)),
            reverified=bool(data.get("reverified", False)),
        )


@dataclass
class LiveUserRequest:
    request_id: str
    phase: str  # phase ID as string (e.g. "2") or "active"
    prompt: str
    timestamp: str = field(default_factory=utc_now_iso)
    source_file: str = "user_request.json"
    archived_file: str = ""
    delivered_to_model: bool = False
    resolved: bool = False
    resolved_at: Optional[str] = None
    # Phase 4 backward-compatible multi-agent supervision metadata
    origin_type: str = "user"  # "user" | "multi_agent_review" | "arbiter"
    origin_actor_id: Optional[str] = None
    finding_ids: List[str] = field(default_factory=list)
    authority_policy_id: Optional[str] = None
    evidence_revision_ids: List[str] = field(default_factory=list)
    priority: str = "normal"  # "critical" | "high" | "medium" | "low" | "normal" | "info"
    dedupe_key: Optional[str] = None
    delivery_state: str = "queued"  # "queued" | "delivered" | "resolved" | "superseded" | "cancelled"
    delivery_policy: str = "safe_tool_boundary"  # "safe_tool_boundary" | "after_current_turn" | "before_phase_completion" | "manual"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LiveUserRequest":
        delivered = bool(data.get("delivered_to_model", False))
        resolved = bool(data.get("resolved", False))
        default_state = "resolved" if resolved else ("delivered" if delivered else "queued")
        raw_findings = data.get("finding_ids")
        raw_revisions = data.get("evidence_revision_ids")
        return cls(
            request_id=str(data["request_id"]),
            phase=str(data.get("phase", "active")),
            prompt=str(data["prompt"]),
            timestamp=str(data.get("timestamp", utc_now_iso())),
            source_file=str(data.get("source_file", "user_request.json")),
            archived_file=str(data.get("archived_file", "")),
            delivered_to_model=delivered,
            resolved=resolved,
            resolved_at=data.get("resolved_at"),
            origin_type=str(data.get("origin_type") or "user"),
            origin_actor_id=(str(data["origin_actor_id"]) if data.get("origin_actor_id") else None),
            finding_ids=[str(x) for x in raw_findings] if isinstance(raw_findings, list) else [],
            authority_policy_id=(str(data["authority_policy_id"]) if data.get("authority_policy_id") else None),
            evidence_revision_ids=[str(x) for x in raw_revisions] if isinstance(raw_revisions, list) else [],
            priority=str(data.get("priority") or "normal"),
            dedupe_key=(str(data["dedupe_key"]) if data.get("dedupe_key") else None),
            delivery_state=str(data.get("delivery_state") or default_state),
            delivery_policy=str(data.get("delivery_policy") or "safe_tool_boundary"),
        )


@dataclass
class VerificationCommandResult:
    command: str
    exit_code: int
    passed: bool
    stdout: str
    stderr: str
    duration_s: float
    executed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationSuiteResult:
    phase_id: int
    status: str  # "passed" | "failed" | "manual_required"
    worktree_fingerprint: str
    command_results: List[VerificationCommandResult] = field(default_factory=list)
    manual_approved: bool = False
    completed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase_id": self.phase_id,
            "status": self.status,
            "worktree_fingerprint": self.worktree_fingerprint,
            "command_results": [r.to_dict() for r in self.command_results],
            "manual_approved": self.manual_approved,
            "completed_at": self.completed_at,
        }