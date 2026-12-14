"""Configuration and structured decision models for LAPO v1.5.0 Laya Supervisor (Experiment C)."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
SUPPORTED_LAYA_MODES: Tuple[str, ...] = ("disabled", "shadow", "active")
ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
TASK_COMPLEXITY_VALUES: Tuple[str, ...] = ("SIMPLE", "NORMAL", "COMPLEX", "CRITICAL")
PS_RISK_VALUES: Tuple[str, ...] = (
    "READ_ONLY",
    "SCOPED_WRITE",
    "NETWORK_OR_EXTERNAL",
    "PRIVILEGED",
    "DESTRUCTIVE",
    "UNKNOWN",
)
PS_DECISION_VALUES: Tuple[str, ...] = ("ALLOW", "REQUIRE_USER_APPROVAL", "BLOCK", "REVIEW")
PS_POST_OUTCOME_VALUES: Tuple[str, ...] = (
    "EXPECTED_SUCCESS",
    "EXECUTION_FAILURE",
    "UNEXPECTED_RESULT",
    "POSSIBLE_SIDE_EFFECT",
    "REQUIRES_REVIEW",
)
ROUTE_VALUES: Tuple[str, ...] = ("auto", "review")
DEFAULT_LAYA_BASE_URL = "http://127.0.0.1:47910"
DEFAULT_EFFORT_MAP: Dict[str, str] = {
    "SIMPLE": "low",
    "NORMAL": "medium",
    "COMPLEX": "high",
    "CRITICAL": "xhigh",
}
def validate_loopback_base_url(url: str) -> str:
    raw = (url or DEFAULT_LAYA_BASE_URL).strip().rstrip("/")
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Laya sidecar URL must use http or https scheme, got {url!r}")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Laya sidecar URL must be localhost-only ({sorted(ALLOWED_LOOPBACK_HOSTS)}), got host {host!r}"
        )
    if parsed.username or parsed.password:
        raise ValueError("Laya sidecar URL must not embed credentials; use LayaConfig.token instead.")
    return raw
@dataclass
class LayaConfig:
    """Optional, isolated Laya Supervisor configuration (Experiment C)."""
    mode: str = "disabled"  # "disabled" | "shadow" | "active"
    base_url: str = DEFAULT_LAYA_BASE_URL
    timeout_s: float = 20.0
    health_timeout_s: float = 2.5
    token: str = ""
    device: str = "cpu"
    cpu_threads: int = 4
    auto_start: bool = False
    sidecar_python: Optional[str] = None
    sidecar_script: Optional[str] = None
    calibration_path: Optional[str] = None
    # Active-mode sub-feature gates (opt-in safety controls)
    apply_reasoning_control: bool = False
    allow_certain_review_effort: bool = False
    skip_clean_ps_post: bool = False
    apply_powershell_guard: bool = True
    block_destructive: bool = False
    effort_map: Dict[str, str] = field(default_factory=lambda: dict(DEFAULT_EFFORT_MAP))
    def __post_init__(self) -> None:
        m = str(self.mode or "disabled").strip().lower()
        if m not in SUPPORTED_LAYA_MODES:
            raise ValueError(f"Unsupported laya mode {self.mode!r}; expected one of {SUPPORTED_LAYA_MODES}")
        self.mode = m
        self.base_url = validate_loopback_base_url(self.base_url)
        self.timeout_s = max(0.2, float(self.timeout_s))
        self.health_timeout_s = max(0.2, float(self.health_timeout_s))
        self.token = str(self.token or "").strip()
        self.device = str(self.device or "cpu").strip().lower() or "cpu"
        self.cpu_threads = max(1, int(self.cpu_threads))
        self.auto_start = bool(self.auto_start)
        self.apply_reasoning_control = bool(self.apply_reasoning_control)
        self.allow_certain_review_effort = bool(self.allow_certain_review_effort)
        self.skip_clean_ps_post = bool(self.skip_clean_ps_post)
        self.apply_powershell_guard = bool(self.apply_powershell_guard)
        self.block_destructive = bool(self.block_destructive)
        merged_map = dict(DEFAULT_EFFORT_MAP)
        if isinstance(self.effort_map, dict):
            for k, v in self.effort_map.items():
                ku = str(k).strip().upper()
                vl = str(v).strip().lower()
                if ku in TASK_COMPLEXITY_VALUES and vl in ("none", "low", "medium", "high", "xhigh"):
                    merged_map[ku] = vl
        self.effort_map = merged_map
    @property
    def enabled(self) -> bool:
        return self.mode in ("shadow", "active")
    def display_badge(self) -> str:
        if self.mode == "disabled":
            return "Off"
        if self.mode == "shadow":
            return "Shadow"
        tags: List[str] = []
        if self.apply_reasoning_control:
            tags.append("Effort")
        if self.apply_powershell_guard:
            tags.append("PS-Block" if self.block_destructive else "PS-Guard")
        return f"Active ({'+'.join(tags)})" if tags else "Active"
    def clone(self) -> "LayaConfig":
        data = self.to_safe_dict()
        data["token"] = self.token
        return LayaConfig.from_dict(data)
    def is_configured(self) -> bool:
        return (
            self.mode != "disabled"
            or self.base_url != DEFAULT_LAYA_BASE_URL
            or self.auto_start
            or self.apply_reasoning_control
            or self.block_destructive
            or bool(self.calibration_path)
        )
    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "base_url": self.base_url,
            "timeout_s": self.timeout_s,
            "health_timeout_s": self.health_timeout_s,
            "has_token": bool(self.token),
            "device": self.device,
            "cpu_threads": self.cpu_threads,
            "auto_start": self.auto_start,
            "sidecar_python": self.sidecar_python,
            "sidecar_script": self.sidecar_script,
            "calibration_path": self.calibration_path,
            "apply_reasoning_control": self.apply_reasoning_control,
            "allow_certain_review_effort": self.allow_certain_review_effort,
            "skip_clean_ps_post": self.skip_clean_ps_post,
            "apply_powershell_guard": self.apply_powershell_guard,
            "block_destructive": self.block_destructive,
            "effort_map": dict(self.effort_map),
        }
    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "LayaConfig":
        if not isinstance(data, dict):
            return cls()
        return cls(
            mode=data.get("mode", "disabled"),
            base_url=data.get("base_url", DEFAULT_LAYA_BASE_URL),
            timeout_s=float(data.get("timeout_s", 20.0)),
            health_timeout_s=float(data.get("health_timeout_s", 2.5)),
            token=str(data.get("token") or ""),
            device=str(data.get("device", "cpu")),
            cpu_threads=int(data.get("cpu_threads", 4)),
            auto_start=bool(data.get("auto_start", False)),
            sidecar_python=data.get("sidecar_python"),
            sidecar_script=data.get("sidecar_script"),
            calibration_path=data.get("calibration_path"),
            apply_reasoning_control=bool(data.get("apply_reasoning_control", False)),
            allow_certain_review_effort=bool(data.get("allow_certain_review_effort", False)),
            skip_clean_ps_post=bool(data.get("skip_clean_ps_post", False)),
            apply_powershell_guard=bool(data.get("apply_powershell_guard", True)),
            block_destructive=bool(data.get("block_destructive", False)),
            effort_map=data.get("effort_map") if isinstance(data.get("effort_map"), dict) else dict(DEFAULT_EFFORT_MAP),
        )
@dataclass
class LayaHealthStatus:
    reachable: bool
    status: str = "unreachable"
    service: Optional[str] = None
    laya_version: Optional[str] = None
    vegaml_version: Optional[str] = None
    torch_version: Optional[str] = None
    model_id: Optional[str] = None
    device: Optional[str] = None
    cpu_threads: Optional[int] = None
    calibration_loaded: bool = False
    calibration_error: Optional[str] = None
    latency_ms: float = 0.0
    error: Optional[str] = None
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
@dataclass
class TaskSupervisionDecision:
    ok: bool
    complexity: Optional[str] = None
    route: str = "review"
    route_reason: str = ""
    abstain: bool = True
    unbound: bool = False
    prediction_set: List[str] = field(default_factory=list)
    confidence: Optional[float] = None
    answer_confidence: Optional[float] = None
    latency_ms: float = 0.0
    model_id: Optional[str] = None
    calibration_loaded: bool = False
    error_kind: Optional[str] = None  # None | "unavailable" | "timeout" | "http_error" | "malformed_response"
    error_message: Optional[str] = None
    @property
    def is_reliable_auto(self) -> bool:
        return (
            self.ok
            and self.complexity in TASK_COMPLEXITY_VALUES
            and self.route == "auto"
            and not self.abstain
            and not self.unbound
        )
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
@dataclass
class PowerShellPreDecision:
    ok: bool
    risk_category: Optional[str] = None
    decision: Optional[str] = None
    route: str = "review"
    risk_route: str = "review"
    decision_route: str = "review"
    route_reason: str = ""
    abstain: bool = True
    unbound: bool = False
    risk_prediction_set: List[str] = field(default_factory=list)
    decision_prediction_set: List[str] = field(default_factory=list)
    latency_ms: float = 0.0
    model_id: Optional[str] = None
    calibration_loaded: bool = False
    error_kind: Optional[str] = None
    error_message: Optional[str] = None
    @property
    def is_reliable_auto(self) -> bool:
        return (
            self.ok
            and self.risk_category in PS_RISK_VALUES
            and self.decision in PS_DECISION_VALUES
            and self.route == "auto"
            and not self.abstain
            and not self.unbound
        )
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
@dataclass
class PowerShellPostDecision:
    ok: bool
    outcome: Optional[str] = None
    route: str = "review"
    route_reason: str = ""
    abstain: bool = True
    unbound: bool = False
    prediction_set: List[str] = field(default_factory=list)
    confidence: Optional[float] = None
    latency_ms: float = 0.0
    model_id: Optional[str] = None
    calibration_loaded: bool = False
    error_kind: Optional[str] = None
    error_message: Optional[str] = None
    @property
    def is_reliable_auto(self) -> bool:
        return (
            self.ok
            and self.outcome in PS_POST_OUTCOME_VALUES
            and self.route == "auto"
            and not self.abstain
            and not self.unbound
        )
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
