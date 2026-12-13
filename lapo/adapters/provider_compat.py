"""Provider-neutral compatibility, endpoint error classification, redaction, and
read-only diagnostic models shared across local and cloud OpenAI-compatible endpoints.
Strata-specific runtime/HotRod inspection stays strictly in `strata_capabilities.py`.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from lapo.config import DEFAULT_API_KEY, is_private_network_url
STRATA_PROVIDERS = frozenset({"strata", "strata_hotrod"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SENSITIVE_QUERY_KEYS = frozenset(
    {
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
        "sig",
        "signature",
    }
)
_BEARER_HEADER_RE = re.compile(
    r"""(?i)(\bauthorization\s*[:=]\s*bearer\s+)([^\s"',;}\]]+)"""
)
_BARE_BEARER_RE = re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_X_API_KEY_RE = re.compile(r"""(?i)(\bx-api-key\s*[:=]\s*)([^\s"',;}\]]+)""")
_URL_USERINFO_RE = re.compile(r"(https?://|socks5h?://)([^/@\s]+)@")
_URL_QUERY_SECRET_RE = re.compile(
    r"""(?i)([?&](?:api[_-]?key|apikey|key|token|access_token|auth|secret|password|x-api-key)=)([^&\s"']+)"""
)
_REJECTION_PHRASES = (
    "unsupported",
    "not supported",
    "not_supported",
    "unknown",
    "unrecognized",
    "unexpected",
    "extra_forbidden",
    "extra inputs are not permitted",
    "additional properties are not allowed",
    "not permitted",
    "not allowed",
    "invalid",
    "does not support",
    "doesn't support",
    "not available",
    "forbidden",
    "rejected",
    "deprecated",
    "must use",
    "use '",
    'use "',
)
def is_strata_provider(provider: Optional[str]) -> bool:
    return str(provider or "").strip().lower() in STRATA_PROVIDERS
def is_local_or_private_endpoint(url: str) -> bool:
    """True for loopback or private LAN addresses (never public cloud hosts)."""
    try:
        host = (urlsplit(url or "").hostname or "").strip().lower()
    except Exception:
        return False
    if not host:
        return False
    if host in LOOPBACK_HOSTS:
        return True
    return is_private_network_url(url)
def should_probe_strata_endpoints(
    api_base_url: str,
    *,
    route_api_via_proxy: bool = False,
) -> bool:
    """
    Gate Strata/llama.cpp local side-channel probes (`/props`, `/slots`, `/status`,
    `/tokenize`, `/metrics`, local `strata` CLI) so remote cloud APIs never receive
    spurious local-engine requests.
    """
    if not api_base_url:
        return False
    if route_api_via_proxy and not is_local_or_private_endpoint(api_base_url):
        return False
    return is_local_or_private_endpoint(api_base_url)
def classify_provider_category(api_base_url: str, detected_provider: Optional[str]) -> str:
    """Classify endpoint into `strata`, `local_openai_compatible`, or `remote_openai_compatible`."""
    if is_strata_provider(detected_provider):
        return "strata"
    if is_local_or_private_endpoint(api_base_url):
        return "local_openai_compatible"
    return "remote_openai_compatible"
def sanitize_url(url: Optional[str]) -> str:
    """
    Return a safe endpoint representation with credentials stripped:
    - removes `user:pass@` userinfo
    - strips sensitive query parameters (`api_key`, `key`, `token`, etc.)
    - drops URL fragments
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        if not parts.scheme and not parts.netloc:
            return _URL_QUERY_SECRET_RE.sub(
                r"\1***REDACTED***",
                _URL_USERINFO_RE.sub(r"\1***REDACTED***@", raw),
            )
        netloc = parts.netloc
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[-1]
        query = ""
        if parts.query:
            kept: List[Tuple[str, str]] = []
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k.strip().lower() in _SENSITIVE_QUERY_KEYS:
                    continue
                kept.append((k, v))
            query = urlencode(kept)
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except Exception:
        cleaned = _URL_USERINFO_RE.sub(r"\1***REDACTED***@", raw)
        return _URL_QUERY_SECRET_RE.sub(r"\1***REDACTED***", cleaned)
def redact_secrets(
    text: str,
    api_key: str = "",
    *,
    min_key_len: int = 4,
    ignore_default_key: bool = False,
) -> str:
    """Redact credentials from error messages, logs, and diagnostics."""
    out = str(text or "")
    if not out:
        return out
    key = str(api_key or "").strip()
    if key and len(key) >= min_key_len and not (ignore_default_key and key == DEFAULT_API_KEY):
        out = out.replace(key, "***REDACTED***")
    out = _BEARER_HEADER_RE.sub(r"\1***REDACTED***", out)
    out = _BARE_BEARER_RE.sub(r"\1***REDACTED***", out)
    out = _X_API_KEY_RE.sub(r"\1***REDACTED***", out)
    out = _URL_USERINFO_RE.sub(r"\1***REDACTED***@", out)
    out = _URL_QUERY_SECRET_RE.sub(r"\1***REDACTED***", out)
    return out
def redact_credentials_for_journal(obj: Any, api_key: str = "") -> Any:
    """
    Recursively redact actual credentials in journal structures while strictly preserving
    ordinary conversation text, prompts, code, and tool payloads needed for crash recovery.
    """
    if isinstance(obj, str):
        return redact_secrets(obj, api_key, min_key_len=6, ignore_default_key=True)
    if isinstance(obj, list):
        return [redact_credentials_for_journal(item, api_key) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_credentials_for_journal(v, api_key) for k, v in obj.items()}
    return obj
def parse_retry_after_seconds(
    headers: Any,
    *,
    default_s: Optional[float] = None,
    max_s: float = 120.0,
) -> Optional[float]:
    """
    Parse HTTP `Retry-After` header supporting both integer/float delta-seconds and
    RFC 7231 HTTP-date values. Returns clamped delay in seconds, or `default_s` if absent/invalid.
    """
    raw: Optional[str] = None
    if headers is not None and hasattr(headers, "get"):
        raw = headers.get("Retry-After") or headers.get("retry-after")
    if raw is None:
        return default_s
    text = str(raw).strip()
    if not text:
        return default_s
    try:
        val = float(text)
        if val < 0:
            return 0.0
        return min(val, float(max_s))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        if dt is None:
            return default_s
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        if delta < 0:
            return 0.0
        return min(delta, float(max_s))
    except Exception:
        return default_s
def classify_endpoint_http_error(
    endpoint: str,
    status_code: int,
    detail: str = "",
) -> Dict[str, Any]:
    """
    Classify HTTP errors according to the actual endpoint path so that e.g. a 404/405
    from `/models` is never misclassified as a failed `/chat/completions` endpoint.
    """
    ep = str(endpoint or "").strip().lower()
    is_models_ep = ep.endswith("/models") or ep == "models"
    is_chat_ep = ep.endswith("/chat/completions") or ep == "chat/completions"
    if status_code == 401:
        category, retryable = "auth_rejected", False
    elif status_code == 403:
        category, retryable = "permission_denied", False
    elif status_code in (404, 405, 501):
        if is_models_ep:
            category, retryable = "models_endpoint_unsupported", False
        elif status_code == 404 and is_chat_ep:
            category, retryable = "endpoint_or_model_not_found", False
        elif status_code == 404:
            category, retryable = "endpoint_not_found", False
        else:
            category, retryable = "method_not_supported", False
    elif status_code == 429:
        category, retryable = "rate_limited", True
    elif status_code in (400, 422):
        category, retryable = "bad_request", False
    elif status_code == 408:
        category, retryable = "request_timeout", True
    elif 500 <= status_code < 600:
        category, retryable = "server_error", True
    else:
        category, retryable = f"http_{status_code}", False
    return {
        "endpoint": endpoint,
        "status_code": int(status_code),
        "category": category,
        "retryable": retryable,
        "detail": str(detail or "").strip()[:400],
    }
def _has_rejection_signal(low_text: str) -> bool:
    return any(p in low_text for p in _REJECTION_PHRASES)
def detect_rejected_optional_param(
    status_code: int,
    error_detail: str,
    *,
    sent_payload_keys: Iterable[str],
    tool_protocol: str = "auto",
    text_tools_supported: bool = True,
) -> Optional[str]:
    """
    Narrow, unambiguous detector for HTTP 400/422 optional-parameter rejections.
    Returns one of:
      - 'stream_options'
      - 'seed'
      - 'reasoning_effort'
      - 'reasoning_budget_tokens'
      - 'max_tokens_to_max_completion_tokens'
      - 'tools_auto_fallback' (ONLY when tool_protocol=='auto' and text_tools_supported is True)
      - None (do not retry)
    """
    if status_code not in (400, 422):
        return None
    low = str(error_detail or "").strip().lower()
    if not low:
        return None
    keys = {str(k) for k in sent_payload_keys}
    if "stream_options" in keys and ("stream_options" in low or "include_usage" in low):
        return "stream_options"
    if not _has_rejection_signal(low):
        return None
    if (
        "max_tokens" in keys
        and "max_completion_tokens" not in keys
        and "max_tokens" in low
        and "max_completion_tokens" in low
    ):
        return "max_tokens_to_max_completion_tokens"
    if "seed" in keys and re.search(r"\bseed\b", low):
        return "seed"
    if "reasoning_effort" in keys and "reasoning_effort" in low:
        return "reasoning_effort"
    if "reasoning_budget_tokens" in keys and (
        "reasoning_budget_tokens" in low or "reasoning_budget" in low
    ):
        return "reasoning_budget_tokens"
    if (
        tool_protocol == "auto"
        and text_tools_supported
        and ("tools" in keys or "tool_choice" in keys)
        and (
            re.search(r"\btool_choice\b", low)
            or re.search(r"\btools\b", low)
            or "tool calling" in low
            or "tool use" in low
            or "function calling" in low
            or "function_calling" in low
        )
        and (
            "not supported" in low
            or "unsupported" in low
            or "does not support" in low
            or "doesn't support" in low
            or "not available" in low
            or "cannot use tools" in low
        )
    ):
        return "tools_auto_fallback"
    return None
@dataclass
class EndpointDiagnosticResult:
    """Read-only diagnostic summary distinguishing detected, verified, unknown, and not_tested states."""
    sanitized_endpoint: str
    provider_category: str
    detected_provider: str
    selected_model: str
    reachable: bool
    auth_status: str  # "ok" | "rejected" | "unknown"
    models_endpoint_status: str  # "available" | "unsupported" | "auth_rejected" | "unreachable" | "error"
    selected_model_status: str  # "found" | "not_found" | "not_specified" | "unknown"
    chat_completions_status: str = "not_tested"  # "verified" | "rejected" | "not_tested" | "error"
    streaming_status: str = "not_tested"  # "verified" | "unavailable" | "not_tested" | "error"
    native_tools_status: str = "not_tested"  # "verified" | "unavailable" | "unknown" | "not_tested"
    live_probe_executed: bool = False
    capabilities: Dict[str, str] = field(default_factory=dict)
    capability_methods: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    def to_dict(self) -> Dict[str, Any]:
        return {
            "sanitized_endpoint": self.sanitized_endpoint,
            "provider_category": self.provider_category,
            "detected_provider": self.detected_provider,
            "selected_model": self.selected_model,
            "reachable": self.reachable,
            "auth_status": self.auth_status,
            "models_endpoint_status": self.models_endpoint_status,
            "selected_model_status": self.selected_model_status,
            "chat_completions_status": self.chat_completions_status,
            "streaming_status": self.streaming_status,
            "native_tools_status": self.native_tools_status,
            "live_probe_executed": self.live_probe_executed,
            "capabilities": dict(self.capabilities),
            "capability_methods": dict(self.capability_methods),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }
