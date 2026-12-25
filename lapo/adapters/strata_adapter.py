"""
Resilient Strata / OpenAI-compatible HTTP & SSE adapter with:
- Automatic loopback & private LAN (e.g. MikroTik 192.168.x.x / 10.x.x.x) proxy bypass
- Optional explicit Primary -> Fallback proxy routing for remote/segmented LLM endpoints
- Explicit UTF-8 SSE streaming (reasoning_content / reasoning / thinking / inline <think> tags)
  and live tool-argument progress telemetry
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlparse

import requests

from lapo.config import (
    LOCAL_BYPASS_PROXIES,
    RuntimeConfig,
    is_private_network_url,
    resolve_active_proxy,
    QWEN4_THINKING_SAMPLING_DEFAULTS,
    normalize_sampling_overrides,
)
from lapo.events import EventBus, EventType
VISION_AVAILABLE = "available"
VISION_UNAVAILABLE = "unavailable"
VISION_UNKNOWN = "unknown"
from lapo.adapters.provider_compat import (
    EndpointDiagnosticResult,
    classify_endpoint_http_error,
    classify_provider_category,
    detect_rejected_optional_param,
    is_strata_provider,
    parse_retry_after_seconds,
    redact_secrets,
    sanitize_url,
    should_probe_strata_endpoints,
)
from lapo.adapters.strata_capabilities import (
    inspect_runtime_capabilities,
    normalize_strata_metrics,
    parse_strata_scan_output,
)
from lapo.models import (
    CAPABILITY_METHOD_DETECTED,
    CAPABILITY_METHOD_NOT_TESTED,
    CAPABILITY_METHOD_RUNTIME_REJECTED,
    CAPABILITY_METHOD_VERIFIED,
    CAPABILITY_SUPPORTED,
    CAPABILITY_UNKNOWN,
    CAPABILITY_UNSUPPORTED,
    ModelAvailability,
    ModelInfo,
    RuntimeCapabilities,
    normalize_reasoning_budget_tokens,
    normalize_reasoning_effort,
)


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_loopback_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").strip().lower()
        return host in LOOPBACK_HOSTS
    except Exception:
        return False


def _sanitize_error(err: Exception, api_key: str) -> str:
    return redact_secrets(str(err), api_key)


def _resolve_cli_binary(name: str) -> Optional[str]:
    found = shutil.which(name)
    if not found and os.name == "nt":
        found = shutil.which(f"{name}.exe") or shutil.which(f"{name}.cmd")
    return found


class _InlineThinkSplitter:
    """
    Separates <think>...</think> and <thought>...</thought> blocks streamed
    inside `delta.content` (or non-streaming `message.content`), even when
    tags are split across SSE chunk boundaries.
    """

    _OPEN_TAGS = ("<think>", "<thought>")
    _CLOSE_TAGS = ("</think>", "</thought>")

    def __init__(self) -> None:
        self.in_think = False
        self._buf = ""

    def feed(self, text: str) -> Tuple[str, str]:
        if not text:
            return "", ""
        self._buf += text
        r_out: List[str] = []
        c_out: List[str] = []

        while self._buf:
            tags = self._CLOSE_TAGS if self.in_think else self._OPEN_TAGS
            lower_buf = self._buf.lower()
            best_idx = -1
            best_tag = ""
            for tag in tags:
                idx = lower_buf.find(tag)
                if idx != -1 and (best_idx == -1 or idx < best_idx):
                    best_idx = idx
                    best_tag = tag

            if best_idx != -1:
                before = self._buf[:best_idx]
                if before:
                    (r_out if self.in_think else c_out).append(before)
                self._buf = self._buf[best_idx + len(best_tag):]
                self.in_think = not self.in_think
                continue

            # Hold back any trailing substring that could be the prefix of an opening/closing tag
            keep = 0
            max_len = max(len(t) for t in tags) - 1
            start_scan = max(0, len(lower_buf) - max_len)
            for i in range(start_scan, len(lower_buf)):
                tail = lower_buf[i:]
                if any(t.startswith(tail) for t in tags):
                    keep = len(tail)
                    break

            emit_len = len(self._buf) - keep
            if emit_len > 0:
                chunk = self._buf[:emit_len]
                (r_out if self.in_think else c_out).append(chunk)
                self._buf = self._buf[emit_len:]
            break

        return "".join(r_out), "".join(c_out)

    def flush(self) -> Tuple[str, str]:
        if not self._buf:
            return "", ""
        rem = self._buf
        self._buf = ""
        return (rem, "") if self.in_think else ("", rem)


ENGINE_STARTING = "ENGINE_STARTING"
ENGINE_READY = "ENGINE_READY"
ENGINE_REQUEST_FAILED = "ENGINE_REQUEST_FAILED"
ENGINE_FAULT = "ENGINE_FAULT"
ENGINE_RESTARTING = "ENGINE_RESTARTING"
ENGINE_TERMINATED = "ENGINE_TERMINATED"

_TERMINATED_MARKERS = (
    "engine terminated",
    "stopped restarting",
    "restart limit",
    "max restarts",
    "crashed 3 times",
    "crash limit",
    "permanently stopped",
)

_FAULT_MARKERS = (
    "engine fault",
    "access violation",
    "0xc0000005",
    "segfault",
    "segmentation fault",
    "engine crashed",
    "cuda error",
    "illegal memory access",
)

_OOM_MARKERS = (
    "out of memory",
    "oom",
    "insufficient ram",
    "insufficient memory",
    "cuda out of memory",
)


_IMAGE_DECODE_ERROR_MARKERS = (
    "broken data stream",
    "image could not be read",
    "failed to decode image",
    "cannot identify image",
    "corrupt image",
    "corrupted image",
    "invalid image",
    "unsupported image",
    "failed to load image",
    "stb_image",
    "decode image",
    "malformed image",
)
_VISION_REJECTED_MARKERS = (
    "image input is not supported",
    "does not support image",
    "does not support vision",
    "vision is not enabled",
    "vision not enabled",
    "vision not supported",
    "multimodal is not enabled",
    "multimodal not enabled",
    "not a multimodal",
    "images are not supported",
    "image_url is not supported",
    "image_url not supported",
    "images off",
    "no projector",
    "mmproj",
    "modality not supported",
    "cannot process image",
    "vision_unavailable",
)
class EngineTerminatedError(RuntimeError):
    """Raised when the inference engine has permanently terminated (e.g. Strata 0.1.67 3-crash cap)."""
class NonRetryableAPIError(RuntimeError):
    """Raised on deterministic HTTP 4xx client errors that must not waste retry loops."""
class StreamProtocolError(requests.exceptions.ChunkedEncodingError):
    """Raised when an SSE stream or JSON completion payload is truncated, malformed, or carries a transient error."""


@dataclass
class ServerInspection:
    reachable: bool
    detected_context_tokens: Optional[int] = None
    active_model_ids: List[str] = field(default_factory=list)
    supports_tokenize: bool = False
    server_metadata: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    engine_version: Optional[str] = None
    engine_state: str = ENGINE_READY
    component_versions: Dict[str, Optional[str]] = field(default_factory=dict)
    vision_capability: str = VISION_UNKNOWN
    vision_source: Optional[str] = None
    capabilities: RuntimeCapabilities = field(default_factory=RuntimeCapabilities)
    api_ready: bool = False


@dataclass
class ChatCompletionResult:
    message: Dict[str, Any]
    finish_reason: str
    usage: Dict[str, Any] = field(default_factory=dict)
    timings: Dict[str, Any] = field(default_factory=dict)
    elapsed_s: float = 0.0
    retries_used: int = 0
    was_stopped: bool = False
    watchdog_triggered: bool = False
    watchdog_reason: Optional[str] = None
    engine_state: str = ENGINE_READY
    vision_stripped_images: int = 0
    vision_fallback_reason: Optional[str] = None


class StrataAdapter:
    """
    Handles model discovery, server telemetry, exact POST /tokenize counting,
    resilient UTF-8 SSE streaming (reasoning + content + fragmented tool_calls),
    smart LAN/proxy routing, and verified model unload.
    """

    def __init__(self, config: RuntimeConfig, event_bus: Optional[EventBus] = None) -> None:
        self.config = config
        self.events = event_bus or EventBus()
        self._proxies, self.api_route_summary = self._resolve_request_proxies()
        self.vision_capability: str = VISION_UNKNOWN
        self.vision_source: Optional[str] = None
        self.capabilities: RuntimeCapabilities = RuntimeCapabilities()
        self.last_normalized_metrics: Optional[Dict[str, Any]] = None
        self.last_error_category: Optional[str] = None
        self.last_models_http_status: Optional[int] = None
        self.last_models_error_category: Optional[str] = None

    def _resolve_request_proxies(self) -> Tuple[Optional[Dict[str, Optional[str]]], str]:
        """
        Determine exact proxy dictionary for LLM API requests:
        1. Loopback (127.0.0.1/localhost/::1): ALWAYS direct bypass.
        2. Explicit `route_api_via_proxy=True`: route via active Primary -> Fallback proxy.
        3. Private LAN (192.168.x.x / 10.x.x.x / 172.16-31.x.x / .local): direct bypass so
           OS VPN/proxy never breaks LAN/MikroTik private-IP model servers.
        4. Public/External URL with configured proxies: use active Primary -> Fallback proxy.
        """
        url = self.config.api_base_url
        if is_loopback_url(url):
            return LOCAL_BYPASS_PROXIES, "direct (loopback bypass)"

        if self.config.route_api_via_proxy:
            active, label = resolve_active_proxy(self.config.primary_proxy, self.config.fallback_proxy)
            if active:
                return {"http": active, "https": active}, f"proxy ({label}: {active})"
            return LOCAL_BYPASS_PROXIES, "direct (configured proxy unreachable)"

        if is_private_network_url(url):
            return LOCAL_BYPASS_PROXIES, "direct (private LAN / MikroTik bypass)"

        active, label = resolve_active_proxy(self.config.primary_proxy, self.config.fallback_proxy)
        if active:
            return {"http": active, "https": active}, f"proxy ({label}: {active})"

        return None, "system default"

    @property
    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        return headers

    @staticmethod
    def _normalize_media_type(raw_ct: Any) -> Optional[str]:
        if not raw_ct:
            return None
        mt = str(raw_ct).split(";", 1)[0].strip().lower()
        return mt[:64] if mt else None
    @staticmethod
    def _looks_like_html(media_type: Optional[str], text_sample: str) -> bool:
        if media_type in ("text/html", "application/xhtml+xml"):
            return True
        head = (text_sample or "").lstrip().lower()
        return head.startswith(("<!doctype", "<html", "<head", "<body", "<script", "<title", "<meta"))
    @staticmethod
    def _make_fetch_diag(
        *,
        status: str,
        reason: str,
        content_type: Optional[str],
        http_status: Optional[int],
        endpoint: str,
    ) -> Dict[str, Any]:
        return {
            "status": status,
            "reason": reason,
            "content_type": content_type,
            "http_status": http_status,
            "endpoint": endpoint,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    @staticmethod
    def _parse_prometheus_labels(raw: str) -> Dict[str, str]:
        """Retain only bounded, non-sensitive labels needed to distinguish runtime series."""
        labels: Dict[str, str] = {}
        index = 0
        length = len(raw)
        allowed_states = {
            "idle", "running", "waiting", "processing", "busy", "queued", "prefill", "decode"
        }
        while index < length:
            while index < length and (raw[index].isspace() or raw[index] == ","):
                index += 1
            if index >= length:
                break
            key_start = index
            while index < length and (raw[index].isalnum() or raw[index] == "_"):
                index += 1
            key = raw[key_start:index]
            while index < length and raw[index].isspace():
                index += 1
            if not key or index >= length or raw[index] != "=":
                break
            index += 1
            while index < length and raw[index].isspace():
                index += 1
            if index >= length or raw[index] != '"':
                break
            value_start = index
            index += 1
            escaped = False
            while index < length:
                char = raw[index]
                index += 1
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    break
            else:
                break
            try:
                value = json.loads(raw[value_start:index])
            except (TypeError, ValueError):
                value = None
            if isinstance(value, str):
                if key == "gpu" and re.fullmatch(r"\d{1,3}", value):
                    gpu_index = int(value)
                    if 0 <= gpu_index <= 255:
                        labels["gpu"] = str(gpu_index)
                elif key == "state" and value.lower() in allowed_states:
                    labels["state"] = value.lower()
            while index < length and raw[index].isspace():
                index += 1
            if index < length and raw[index] == ",":
                index += 1
        return labels

    @staticmethod
    def _parse_prometheus_metrics(text: str) -> Optional[Dict[str, Any]]:
        """Parse bounded Prometheus samples, preserving only safe GPU/state label dimensions."""
        samples: Dict[str, List[float]] = {}
        labelled_samples: Dict[str, List[Dict[str, Any]]] = {}
        metric_name_re = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
        value_re = re.compile(
            r"^([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|[-+]?Inf|NaN)$"
        )
        timestamp_re = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$")
        for line in (text or "").splitlines()[:20000]:
            cleaned = line.strip()
            if not cleaned or cleaned.startswith("#"):
                continue

            # Find the sample/value boundary without splitting spaces or braces inside
            # quoted label values (e.g. desc="GPU {0}, high memory").
            index = 0
            while index < len(cleaned) and not cleaned[index].isspace() and cleaned[index] != "{":
                index += 1
            if index < len(cleaned) and cleaned[index] == "{":
                index += 1
                in_quotes = False
                escaped = False
                while index < len(cleaned):
                    char = cleaned[index]
                    index += 1
                    if in_quotes:
                        if escaped:
                            escaped = False
                        elif char == "\\":
                            escaped = True
                        elif char == '"':
                            in_quotes = False
                    elif char == '"':
                        in_quotes = True
                    elif char == "}":
                        break
                else:
                    continue
                if in_quotes:
                    continue
            metric_token = cleaned[:index]
            sample_parts = cleaned[index:].split()
            if len(sample_parts) not in (1, 2):
                continue
            if metric_token.endswith("}"):
                metric_name = metric_token.split("{", 1)[0]
                labels_blob = metric_token[metric_token.find("{") + 1:-1]
            else:
                metric_name = metric_token
                labels_blob = ""
            if not metric_name_re.fullmatch(metric_name) or value_re.fullmatch(sample_parts[0]) is None:
                continue
            # OpenMetrics timestamps may be integer or floating-point seconds.
            if len(sample_parts) == 2 and timestamp_re.fullmatch(sample_parts[1]) is None:
                continue
            if metric_name not in samples and len(samples) >= 500:
                continue
            try:
                value = float(sample_parts[0])
            except (TypeError, ValueError, OverflowError):
                continue
            if not math.isfinite(value):
                continue
            bucket = samples.setdefault(metric_name, [])
            if len(bucket) >= 32:
                continue
            bucket.append(value)
            if labels_blob:
                safe_labels = StrataAdapter._parse_prometheus_labels(labels_blob)
                if safe_labels:
                    series = labelled_samples.setdefault(metric_name, [])
                    if len(series) < 32:
                        series.append({"labels": safe_labels, "value": value})
        if not samples:
            return None
        values: Dict[str, Any] = {
            name: items[0] if len(items) == 1 else items
            for name, items in samples.items()
        }
        parsed: Dict[str, Any] = {"_format": "prometheus", "prometheus_metrics": values}
        if labelled_samples:
            parsed["prometheus_series"] = labelled_samples
        return parsed

    def _safe_get_prometheus(self, url: str, timeout: float = 6.0) -> Optional[Dict[str, Any]]:
        """Fetch only Prometheus text; HTML and arbitrary text are never parsed as telemetry."""
        endpoint = urlparse(url).path or "/"
        self._last_http_prometheus_diag = None
        try:
            headers = {
                **self._headers,
                "Accept": "text/plain; version=0.0.4, application/openmetrics-text",
            }
            response = requests.get(
                url,
                headers=headers,
                proxies=self._proxies,
                timeout=timeout,
            )
            status_code = int(getattr(response, "status_code", 0) or 0)
            response_headers = getattr(response, "headers", None) or {}
            raw_ct = (
                response_headers.get("Content-Type") or response_headers.get("content-type")
                if hasattr(response_headers, "get") else None
            )
            media_type = self._normalize_media_type(raw_ct)
            raw_body = getattr(response, "content", b"") or b""
            body = raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, bytes) else str(raw_body)
            if self._looks_like_html(media_type, body[:256]):
                self._last_http_prometheus_diag = self._make_fetch_diag(
                    status="unavailable",
                    reason="html_proxy_response",
                    content_type=media_type or "text/html",
                    http_status=status_code or None,
                    endpoint=endpoint,
                )
                return None
            if status_code != 200:
                reason = f"http_{status_code}_unsupported" if status_code in (404, 405, 501) else (
                    f"http_{status_code}" if status_code else "http_error"
                )
                self._last_http_prometheus_diag = self._make_fetch_diag(
                    status="unavailable",
                    reason=reason,
                    content_type=media_type,
                    http_status=status_code or None,
                    endpoint=endpoint,
                )
                return None
            parsed = self._parse_prometheus_metrics(body)
            if parsed is None:
                self._last_http_prometheus_diag = self._make_fetch_diag(
                    status="unavailable",
                    reason="invalid_prometheus_response",
                    content_type=media_type,
                    http_status=200,
                    endpoint=endpoint,
                )
                return None
            diag = self._make_fetch_diag(
                status="available",
                reason="ok_prometheus",
                content_type=media_type or "text/plain",
                http_status=200,
                endpoint=endpoint,
            )
            diag["format"] = "prometheus"
            self._last_http_prometheus_diag = diag
            return parsed
        except requests.Timeout:
            self._last_http_prometheus_diag = self._make_fetch_diag(
                status="unavailable", reason="timeout", content_type=None, http_status=None, endpoint=endpoint
            )
        except requests.RequestException:
            self._last_http_prometheus_diag = self._make_fetch_diag(
                status="unavailable", reason="connection_error", content_type=None, http_status=None, endpoint=endpoint
            )
        except Exception:
            self._last_http_prometheus_diag = self._make_fetch_diag(
                status="unavailable", reason="fetch_error", content_type=None, http_status=None, endpoint=endpoint
            )
        return None

    def _safe_get_json(self, url: str, timeout: float = 8.0) -> Optional[Any]:
        endpoint = urlparse(url).path or "/"
        self._last_http_json_diag = None
        try:
            hdrs = {**self._headers, "Accept": "application/json"}
            resp = requests.get(
                url,
                headers=hdrs,
                proxies=self._proxies,
                timeout=timeout,
            )
            status_code = getattr(resp, "status_code", None)
            resp_headers = getattr(resp, "headers", None) or {}
            raw_ct = resp_headers.get("Content-Type") or resp_headers.get("content-type") if hasattr(resp_headers, "get") else None
            media_type = self._normalize_media_type(raw_ct)
            raw_content = getattr(resp, "content", b"") or b""
            if isinstance(raw_content, bytes):
                text = raw_content.decode("utf-8", errors="replace").strip()
            else:
                text = str(raw_content).strip()
            is_html = self._looks_like_html(media_type, text[:256])
            if status_code == 200:
                if not text:
                    self._last_http_json_diag = self._make_fetch_diag(
                        status="unavailable",
                        reason="empty_response",
                        content_type=media_type,
                        http_status=200,
                        endpoint=endpoint,
                    )
                    return None
                if is_html:
                    self._last_http_json_diag = self._make_fetch_diag(
                        status="unavailable",
                        reason="html_proxy_response",
                        content_type=media_type or "text/html",
                        http_status=200,
                        endpoint=endpoint,
                    )
                    return None
                if text.startswith("{") or text.startswith("["):
                    try:
                        parsed = json.loads(text)
                        self._last_http_json_diag = self._make_fetch_diag(
                            status="available",
                            reason="ok",
                            content_type=media_type or "application/json",
                            http_status=200,
                            endpoint=endpoint,
                        )
                        return parsed
                    except json.JSONDecodeError:
                        self._last_http_json_diag = self._make_fetch_diag(
                            status="unavailable",
                            reason="invalid_json",
                            content_type=media_type,
                            http_status=200,
                            endpoint=endpoint,
                        )
                        return None
                self._last_http_json_diag = self._make_fetch_diag(
                    status="unavailable",
                    reason="non_json_response",
                    content_type=media_type,
                    http_status=200,
                    endpoint=endpoint,
                )
                return None
            if is_html:
                self._last_http_json_diag = self._make_fetch_diag(
                    status="unavailable",
                    reason="html_proxy_response",
                    content_type=media_type or "text/html",
                    http_status=int(status_code) if isinstance(status_code, int) else None,
                    endpoint=endpoint,
                )
                return None
            if status_code in (404, 405, 501):
                self._last_http_json_diag = self._make_fetch_diag(
                    status="unavailable",
                    reason=f"http_{status_code}_unsupported",
                    content_type=media_type,
                    http_status=int(status_code),
                    endpoint=endpoint,
                )
                return None
            self._last_http_json_diag = self._make_fetch_diag(
                status="unavailable",
                reason=f"http_{status_code}" if isinstance(status_code, int) else "http_error",
                content_type=media_type,
                http_status=int(status_code) if isinstance(status_code, int) else None,
                endpoint=endpoint,
            )
        except requests.Timeout:
            self._last_http_json_diag = self._make_fetch_diag(
                status="unavailable",
                reason="timeout",
                content_type=None,
                http_status=None,
                endpoint=endpoint,
            )
        except requests.RequestException:
            self._last_http_json_diag = self._make_fetch_diag(
                status="unavailable",
                reason="connection_error",
                content_type=None,
                http_status=None,
                endpoint=endpoint,
            )
        except Exception:
            self._last_http_json_diag = self._make_fetch_diag(
                status="unavailable",
                reason="fetch_error",
                content_type=None,
                http_status=None,
                endpoint=endpoint,
            )
        return None

    # ------------------------------------------------------------------
    # Model Discovery (Strata CLI inventory + Live API /v1/models)
    # ------------------------------------------------------------------
    def _query_strata_cli_installed_models(self) -> Dict[str, Dict[str, Any]]:
        strata_bin = _resolve_cli_binary("strata")
        if not strata_bin:
            return {}

        installed: Dict[str, Dict[str, Any]] = {}

        try:
            proc = subprocess.run(
                [strata_bin, "models", "list", "--installed", "--output", "json"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode == 0 and proc.stdout.strip():
                raw = json.loads(proc.stdout)
                items = raw if isinstance(raw, list) else raw.get("models") or raw.get("data") or []
                for item in items:
                    if isinstance(item, dict):
                        mid = item.get("id") or item.get("name") or item.get("model")
                        if mid:
                            installed[str(mid)] = item
                    elif isinstance(item, str) and item.strip():
                        installed[item.strip()] = {}
                if installed:
                    return installed
        except Exception:
            pass

        try:
            proc = subprocess.run(
                [strata_bin, "models", "list", "--installed"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode == 0 and proc.stdout.strip():
                for line in proc.stdout.splitlines():
                    cleaned = line.strip()
                    if not cleaned or cleaned.lower().startswith(("name", "id", "model", "---", "===")):
                        continue
                    token = re.split(r"\s{2,}|\t", cleaned)[0].strip()
                    if token and not token.startswith("-"):
                        installed[token] = {"raw_line": cleaned}
        except Exception:
            pass

        return installed

    def _query_api_models_detailed(
        self,
    ) -> Tuple[bool, Dict[str, Dict[str, Any]], Optional[str], Optional[int], str]:
        url = f"{self.config.api_base_url}/models"
        self.last_models_http_status = None
        self.last_models_error_category = None
        try:
            resp = requests.get(
                url,
                headers=self._headers,
                proxies=self._proxies,
                timeout=min(10, self.config.connect_timeout_s),
            )
            status_code = int(getattr(resp, "status_code", 0) or 0)
            self.last_models_http_status = status_code or None
            if status_code >= 400:
                raw_body = getattr(resp, "content", b"") or b""
                detail = redact_secrets(
                    self._extract_http_error_detail(raw_body, status_code),
                    self.config.api_key,
                )
                err_info = classify_endpoint_http_error("/v1/models", status_code, detail)
                cat = err_info["category"]
                self.last_models_error_category = cat
                return False, {}, f"HTTP {status_code} ({cat}): {detail}", status_code, cat
            data = json.loads(resp.content.decode("utf-8", errors="replace"))
            model_list = data.get("data") or data.get("models") or []
            api_models: Dict[str, Dict[str, Any]] = {}
            for item in model_list:
                if isinstance(item, dict):
                    mid = item.get("id") or item.get("name")
                    if mid:
                        api_models[str(mid)] = item
                elif isinstance(item, str) and item.strip():
                    api_models[item.strip()] = {}
            self.last_models_error_category = "ok"
            return True, api_models, None, status_code or 200, "ok"
        except Exception as err:
            self.last_models_error_category = "unreachable"
            return False, {}, _sanitize_error(err, self.config.api_key), None, "unreachable"
    def _query_api_models(self) -> Tuple[bool, Dict[str, Dict[str, Any]], Optional[str]]:
        ok, api_models, err, _status, _cat = self._query_api_models_detailed()
        return ok, api_models, err
    @staticmethod
    def _api_models_look_non_strata(api_map: Dict[str, Dict[str, Any]]) -> bool:
        if not api_map:
            return False
        non_strata_local_markers = ("lmstudio", "lm-studio", "organization_owner", "ollama", "vllm")
        for mdata in api_map.values():
            if not isinstance(mdata, dict):
                continue
            blob = " ".join(
                str(mdata.get(k) or "")
                for k in ("owned_by", "provider", "server", "engine", "engine_name")
            ).lower()
            if "strata" in blob or "hotrod" in blob:
                return False
            if any(m in blob for m in non_strata_local_markers):
                return True
        return False

    @staticmethod
    def _extract_context_from_model_obj(obj: Dict[str, Any]) -> Optional[int]:
        if not isinstance(obj, dict):
            return None
        meta = obj.get("meta") if isinstance(obj.get("meta"), dict) else {}
        candidates = (
            obj.get("context_length"),
            obj.get("max_model_len"),
            obj.get("n_ctx"),
            obj.get("max_context_length"),
            meta.get("n_ctx"),
            meta.get("n_ctx_train"),
        )
        for val in candidates:
            if val is not None:
                try:
                    ival = int(val)
                    if ival > 0:
                        return ival
                except (TypeError, ValueError):
                    pass
        return None

    @staticmethod
    def _is_custom_model_obj(obj: Dict[str, Any]) -> bool:
        if not isinstance(obj, dict):
            return False
        if obj.get("custom") is True or obj.get("is_custom") is True:
            return True
        if obj.get("model_path") or obj.get("local_path") or obj.get("gguf_path"):
            return True
        owned = str(obj.get("owned_by") or "").lower()
        return owned in ("local", "custom", "user")

    def _query_strata_cli_versions(self) -> Dict[str, Optional[str]]:
        versions: Dict[str, Optional[str]] = {"app": None, "control": None}
        strata_bin = _resolve_cli_binary("strata")
        if not strata_bin:
            return versions
        try:
            proc = subprocess.run(
                [strata_bin, "--version"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=6,
                encoding="utf-8",
                errors="replace",
            )
            out = (proc.stdout or proc.stderr or "").strip()
            if proc.returncode == 0 and out:
                m_app = re.search(r"strata\s+([0-9]+\.[0-9]+\.[0-9A-Za-z._-]+)", out, re.IGNORECASE)
                if m_app:
                    versions["app"] = m_app.group(1)
                m_ctrl = re.search(r"(?:build|control)\s+([0-9]+\.[0-9]+\.[0-9A-Za-z._-]+)", out, re.IGNORECASE)
                if m_ctrl:
                    versions["control"] = m_ctrl.group(1)
        except Exception:
            pass
        return versions

    def _query_strata_cli_engines(self) -> Dict[str, Dict[str, Any]]:
        """Read-only inventory from `strata components engines` (never mutates/downloads)."""
        engines: Dict[str, Dict[str, Any]] = {}
        strata_bin = _resolve_cli_binary("strata")
        if not strata_bin:
            return engines
        try:
            proc = subprocess.run(
                [strata_bin, "components", "engines"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=6,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode != 0 or not proc.stdout:
                return engines
            current_section: Optional[str] = None
            for raw_line in proc.stdout.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("`") or stripped.lower().startswith("engines on this computer"):
                    continue
                if not raw_line.startswith((" ", "\t")):
                    current_section = stripped.lower()
                    continue
                if not current_section:
                    continue
                m = re.match(r"^([0-9]+\.[0-9]+\.[0-9A-Za-z._-]+)\s+(.+)$", stripped)
                if not m:
                    continue
                ver = m.group(1)
                rest = m.group(2)
                in_use = "in use" in rest.lower()
                backend = None
                for bk in ("cuda", "hip", "rocm", "metal", "sycl"):
                    if bk in rest.lower():
                        backend = "hip" if bk == "rocm" else bk
                        break
                entry = {"version": ver, "backend": backend, "in_use": in_use}
                if in_use or current_section not in engines:
                    engines[current_section] = entry
        except Exception:
            pass
        return engines
    def _query_strata_local_model_config(self, model_id: str) -> Optional[Dict[str, Any]]:
        """
        Read-only exact-model inspection via `strata models inspect <model_id>`.
        Returns only safe, non-sensitive runtime metadata keys when `model_name == model_id`.
        """
        mid = str(model_id or "").strip()
        if not mid:
            return None
        strata_bin = _resolve_cli_binary("strata")
        if not strata_bin:
            return None
        try:
            proc = subprocess.run(
                [strata_bin, "models", "inspect", mid],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=6,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode != 0 or not proc.stdout:
                return None
            cfg_path_str: Optional[str] = None
            for line in proc.stdout.splitlines():
                m = re.match(r"^\s*Config:\s*(.+?)\s*$", line)
                if m:
                    cfg_path_str = m.group(1).strip()
                    break
            if not cfg_path_str:
                return None
            from pathlib import Path as _Path
            cfg_path = _Path(cfg_path_str)
            if not cfg_path.is_file():
                return None
            raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            if not isinstance(raw_cfg, dict):
                return None
            if str(raw_cfg.get("model_name") or "").strip() != mid:
                return None
            safe: Dict[str, Any] = {}
            for k in ("exe", "arch", "effort", "drafting", "qwen4_mtp_mode", "thinking"):
                val = raw_cfg.get(k)
                if isinstance(val, str) and val.strip():
                    safe[k] = val.strip()
            args_list = raw_cfg.get("args")
            if isinstance(args_list, list):
                arg_tokens = [str(x).lower() for x in args_list]
                if "--pack" in arg_tokens:
                    safe["model_source"] = "strata_pack"
                elif any(tok.endswith(".gguf") for tok in arg_tokens):
                    safe["model_source"] = "gguf"
            return safe or None
        except Exception:
            return None
    def discover_models(self) -> Tuple[List[ModelInfo], Optional[str]]:
        api_ok, api_map, api_err = self._query_api_models()
        allow_local_strata = should_probe_strata_endpoints(
            self.config.api_base_url,
            route_api_via_proxy=bool(getattr(self.config, "route_api_via_proxy", False)),
        )
        if allow_local_strata and not (api_ok and self._api_models_look_non_strata(api_map)):
            installed_map = self._query_strata_cli_installed_models()
        else:
            installed_map = {}

        results: List[ModelInfo] = []
        seen: set[str] = set()

        for mid, mdata in api_map.items():
            seen.add(mid)
            ctx = self._extract_context_from_model_obj(mdata)
            is_custom = self._is_custom_model_obj(mdata)
            if mid in installed_map:
                avail = ModelAvailability.ACTIVE
                source = "strata+api"
                merged_details = {**installed_map[mid], **mdata}
                if ctx is None:
                    ctx = self._extract_context_from_model_obj(installed_map[mid])
                is_custom = is_custom or self._is_custom_model_obj(installed_map[mid])
            else:
                status_val = ""
                if isinstance(mdata.get("status"), dict):
                    status_val = str(mdata["status"].get("value") or "").lower()
                avail = ModelAvailability.ACTIVE if (is_custom and status_val == "loaded") else ModelAvailability.API_ONLY
                source = "custom_api" if is_custom else "api"
                merged_details = dict(mdata)

            if is_custom:
                merged_details["is_custom"] = True

            results.append(
                ModelInfo(
                    id=mid,
                    availability=avail,
                    context_length=ctx,
                    source=source,
                    details=merged_details,
                )
            )

        for mid, idata in installed_map.items():
            if mid in seen:
                continue
            ctx = self._extract_context_from_model_obj(idata)
            results.append(
                ModelInfo(
                    id=mid,
                    availability=ModelAvailability.INSTALLED_NOT_LOADED,
                    context_length=ctx,
                    source="strata_cli",
                    details=idata,
                )
            )

        error_msg = None if api_ok else api_err
        return results, error_msg

    # ------------------------------------------------------------------
    # Server Inspection & Exact Context Detection
    # ------------------------------------------------------------------
    @staticmethod
    def _extract_vision_from_metadata(
        props: Optional[Dict[str, Any]],
        model_obj: Optional[Dict[str, Any]],
    ) -> Tuple[str, Optional[str]]:
        """
        Determine vision capability strictly from explicit server metadata (never guess by model name).
        Supports Strata/llama.cpp `/props` (`modalities.vision`) and `/v1/models`
        (`architecture.input_modalities`, `input_modalities`, `capabilities.vision`, `modalities`).
        """
        if isinstance(props, dict):
            mods = props.get("modalities")
            if isinstance(mods, dict) and isinstance(mods.get("vision"), bool):
                return (VISION_AVAILABLE if mods["vision"] else VISION_UNAVAILABLE), "props.modalities.vision"
            if isinstance(props.get("vision"), bool):
                return (VISION_AVAILABLE if props["vision"] else VISION_UNAVAILABLE), "props.vision"
            caps = props.get("capabilities")
            if isinstance(caps, dict) and isinstance(caps.get("vision"), bool):
                return (VISION_AVAILABLE if caps["vision"] else VISION_UNAVAILABLE), "props.capabilities.vision"
            if isinstance(caps, list) and caps:
                lowered = {str(x).strip().lower() for x in caps}
                if lowered & {"vision", "image", "images", "multimodal"}:
                    return VISION_AVAILABLE, "props.capabilities"
        if isinstance(model_obj, dict):
            candidates: List[Tuple[str, Any]] = []
            arch = model_obj.get("architecture")
            if isinstance(arch, dict):
                candidates.append(("models.architecture.input_modalities", arch.get("input_modalities")))
                candidates.append(("models.architecture.modalities", arch.get("modalities")))
            meta = model_obj.get("meta")
            if isinstance(meta, dict):
                candidates.append(("models.meta.input_modalities", meta.get("input_modalities")))
                candidates.append(("models.meta.modalities", meta.get("modalities")))
                if isinstance(meta.get("vision"), bool):
                    return (VISION_AVAILABLE if meta["vision"] else VISION_UNAVAILABLE), "models.meta.vision"
            candidates.append(("models.input_modalities", model_obj.get("input_modalities")))
            candidates.append(("models.modalities", model_obj.get("modalities")))
            for src_name, val in candidates:
                if isinstance(val, dict) and isinstance(val.get("vision"), bool):
                    return (VISION_AVAILABLE if val["vision"] else VISION_UNAVAILABLE), f"{src_name}.vision"
                if isinstance(val, (list, tuple)) and len(val) > 0:
                    lowered = {str(x).strip().lower() for x in val if str(x).strip()}
                    if lowered & {"image", "images", "vision", "multimodal"}:
                        return VISION_AVAILABLE, src_name
                    if "text" in lowered:
                        return VISION_UNAVAILABLE, src_name
            caps = model_obj.get("capabilities")
            if isinstance(caps, dict) and isinstance(caps.get("vision"), bool):
                return (VISION_AVAILABLE if caps["vision"] else VISION_UNAVAILABLE), "models.capabilities.vision"
            for bool_key in ("supports_vision", "vision"):
                if isinstance(model_obj.get(bool_key), bool):
                    return (VISION_AVAILABLE if model_obj[bool_key] else VISION_UNAVAILABLE), f"models.{bool_key}"
        return VISION_UNKNOWN, None
    @staticmethod
    def _extract_http_error_detail(raw_body: bytes, status_code: int) -> str:
        text = raw_body[:1500].decode("utf-8", errors="replace").strip()
        if not text:
            return f"HTTP {status_code}"
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                err_obj = parsed.get("error")
                if isinstance(err_obj, dict):
                    msg = err_obj.get("message") or err_obj.get("detail") or err_obj.get("type")
                    if msg:
                        return str(msg).strip()
                elif isinstance(err_obj, str) and err_obj.strip():
                    return err_obj.strip()
                for k in ("message", "detail", "reason"):
                    if parsed.get(k):
                        return str(parsed[k]).strip()
        except Exception:
            pass
        return text[:400]
    @classmethod
    def _classify_http_4xx_error(
        cls,
        status_code: int,
        raw_body: bytes,
        *,
        had_images: bool,
    ) -> Tuple[str, str]:
        detail = cls._extract_http_error_detail(raw_body, status_code)
        low = detail.lower()
        if any(m in low for m in _IMAGE_DECODE_ERROR_MARKERS):
            return "image_decode_error", detail
        if any(m in low for m in _VISION_REJECTED_MARKERS):
            return "vision_rejected", detail
        if had_images and ("image" in low or "vision" in low or "multimodal" in low) and (
            "not supported" in low or "unsupported" in low or "disabled" in low or "invalid" in low
        ):
            return "vision_rejected", detail
        return "bad_request", detail
    def inspect_server(self) -> ServerInspection:
        metadata: Dict[str, Any] = {
            "api_route": self.api_route_summary,
            "sanitized_endpoint": sanitize_url(self.config.api_base_url),
        }
        detected_ctx: Optional[int] = None
        reachable = False
        allow_local_probes = should_probe_strata_endpoints(
            self.config.api_base_url,
            route_api_via_proxy=bool(getattr(self.config, "route_api_via_proxy", False)),
        )
        # Query standard OpenAI-compatible /models first (via _query_api_models for full mock/subclass compatibility).
        self.last_models_http_status = None
        self.last_models_error_category = None
        api_ok, api_map, api_err = self._query_api_models()
        models_http_status = self.last_models_http_status
        models_err_cat = self.last_models_error_category
        if api_ok:
            if models_http_status is None:
                models_http_status = 200
            if not models_err_cat:
                models_err_cat = "ok"
        elif not models_err_cat:
            models_err_cat = "unreachable"
        if models_http_status is not None:
            reachable = True
        metadata["models_endpoint_http_status"] = models_http_status
        metadata["models_endpoint_category"] = models_err_cat
        models_ep_status = "available" if api_ok else (
            "unsupported" if models_err_cat == "models_endpoint_unsupported" else (
                "auth_rejected" if models_err_cat in ("auth_rejected", "permission_denied") else (
                    "unreachable" if models_err_cat == "unreachable" else "error"
                )
            )
        )
        metadata["models_endpoint_status"] = models_ep_status
        engine_version: Optional[str] = None
        engine_version_source: Optional[str] = None
        status_obj: Optional[Dict[str, Any]] = None
        non_strata_api = api_ok and self._api_models_look_non_strata(api_map)
        if allow_local_probes and not non_strata_api:
            for props_url in (f"{self.config.server_url}/props", f"{self.config.api_base_url}/props"):
                props = self._safe_get_json(props_url)
                if isinstance(props, dict):
                    reachable = True
                    metadata["props"] = props
                    gen_settings = props.get("default_generation_settings")
                    if isinstance(gen_settings, dict) and gen_settings.get("n_ctx"):
                        try:
                            val = int(gen_settings["n_ctx"])
                            if val > 0:
                                detected_ctx = val
                        except (TypeError, ValueError):
                            pass
                    if detected_ctx is None and props.get("n_ctx"):
                        try:
                            val = int(props["n_ctx"])
                            if val > 0:
                                detected_ctx = val
                        except (TypeError, ValueError):
                            pass
                    break
            slots = self._safe_get_json(f"{self.config.server_url}/slots")
            if isinstance(slots, list) and slots:
                reachable = True
                metadata["slots_count"] = len(slots)
                if detected_ctx is None and isinstance(slots[0], dict) and slots[0].get("n_ctx"):
                    try:
                        val = int(slots[0]["n_ctx"])
                        if val > 0:
                            detected_ctx = val
                    except (TypeError, ValueError):
                        pass
            for status_url in (f"{self.config.api_base_url}/status", f"{self.config.server_url}/status"):
                st = self._safe_get_json(status_url)
                if isinstance(st, dict):
                    reachable = True
                    status_obj = st
                    metadata["status"] = st
                    status_engine = st.get("engine")
                    if (
                        isinstance(status_engine, str)
                        and status_engine.strip()
                        and re.search(r"\d+(?:\.\d+){1,3}", status_engine)
                    ):
                        engine_version = status_engine.strip()[:96]
                        engine_version_source = "server_metadata.engine"
                    if detected_ctx is None:
                        for ctx_key in ("cache_max_tokens", "context", "max_context", "n_ctx"):
                            raw_c = st.get(ctx_key)
                            if isinstance(raw_c, int) and raw_c >= 2048:
                                detected_ctx = raw_c
                                break
                            if isinstance(raw_c, dict):
                                for sub_key in ("native", "max_positions", "max_context"):
                                    sub_c = raw_c.get(sub_key)
                                    if isinstance(sub_c, int) and sub_c >= 2048:
                                        detected_ctx = sub_c
                                        break
                                if detected_ctx is not None:
                                    break
                    break
        active_ids = list(api_map.keys())
        target_model_obj: Optional[Dict[str, Any]] = None
        vision_model_obj: Optional[Dict[str, Any]] = None
        configured_model = (self.config.model_name or "").strip()
        if api_ok:
            reachable = True
            if configured_model:
                vision_model_obj = api_map.get(configured_model)
                target_model_obj = vision_model_obj or (next(iter(api_map.values())) if api_map else None)
            else:
                target_model_obj = next(iter(api_map.values())) if api_map else None
                vision_model_obj = target_model_obj if len(api_map) == 1 else None
            if detected_ctx is None and target_model_obj:
                detected_ctx = self._extract_context_from_model_obj(target_model_obj)
        props_for_vision = metadata.get("props") if isinstance(metadata.get("props"), dict) else None
        vis_cap, vis_src = self._extract_vision_from_metadata(props_for_vision, vision_model_obj)
        probe_model_id = configured_model or (active_ids[0] if len(active_ids) == 1 else "")
        if allow_local_probes and not non_strata_api and vis_cap == VISION_UNKNOWN and probe_model_id:
            q_mid = quote(str(probe_model_id), safe="")
            for m_props_url in (
                f"{self.config.server_url}/props?model={q_mid}",
                f"{self.config.api_base_url}/props?model={q_mid}",
            ):
                m_props = self._safe_get_json(m_props_url, timeout=5.0)
                if isinstance(m_props, dict):
                    metadata["model_props"] = m_props
                    vis_cap, vis_src = self._extract_vision_from_metadata(m_props, vision_model_obj)
                    if vis_cap != VISION_UNKNOWN:
                        break
        self.vision_capability = vis_cap
        self.vision_source = vis_src
        metadata["vision_capability"] = vis_cap
        if vis_src:
            metadata["vision_source"] = vis_src
        if allow_local_probes and not non_strata_api:
            _, tok_exact = self.count_tokens("hello")
        else:
            tok_exact = False
        cli_bin = _resolve_cli_binary("strata") if (allow_local_probes and not non_strata_api) else None
        cli_versions = self._query_strata_cli_versions() if (allow_local_probes and not non_strata_api) else {"app": None, "control": None}
        component_versions: Dict[str, Optional[str]] = {
            "app": cli_versions.get("app"),
            "control": cli_versions.get("control"),
            "engine": engine_version,
            "engine_version_source": engine_version_source,
            "service": str(status_obj.get("service")) if isinstance(status_obj, dict) and status_obj.get("service") else None,
        }
        if isinstance(status_obj, dict):
            if status_obj.get("engine_family"):
                component_versions["engine_family"] = str(status_obj.get("engine_family"))
            if status_obj.get("engine_build"):
                component_versions["engine_build"] = str(status_obj.get("engine_build"))
        metrics_checked = False
        raw_metrics: Optional[Dict[str, Any]] = None
        metrics_fetch_diag: Optional[Dict[str, Any]] = None
        if allow_local_probes and not non_strata_api and reachable and getattr(self.config, "strata_telemetry_enabled", True):
            metrics_checked = True
            raw_metrics = self.fetch_strata_metrics()
            metrics_fetch_diag = getattr(self, "last_metrics_fetch_diagnostic", None)
            if isinstance(metrics_fetch_diag, dict):
                metadata["strata_metrics_fetch"] = dict(metrics_fetch_diag)
            if raw_metrics is not None:
                norm_m = normalize_strata_metrics(raw_metrics)
                self.last_normalized_metrics = norm_m
                if norm_m is not None:
                    metadata["normalized_metrics"] = norm_m
        else:
            self.last_metrics_fetch_diagnostic = self._make_fetch_diag(
                status="not_applicable",
                reason="non_strata_provider" if non_strata_api else "remote_endpoint",
                content_type=None,
                http_status=None,
                endpoint="/metrics",
            )
            metadata["strata_metrics_fetch"] = dict(self.last_metrics_fetch_diagnostic)
        # Strictly exact-selected-model object (never leak first-model capabilities to a different configured model)
        exact_model_obj: Optional[Dict[str, Any]] = None
        if configured_model:
            exact_model_obj = api_map.get(configured_model)
        elif len(api_map) == 1:
            exact_model_obj = next(iter(api_map.values()))
        local_model_cfg: Optional[Dict[str, Any]] = None
        if (
            cli_bin
            and probe_model_id
            and isinstance(exact_model_obj, dict)
            and engine_version is None
            and "strata" in str(exact_model_obj.get("owned_by") or "").lower()
        ):
            local_model_cfg = self._query_strata_local_model_config(probe_model_id)
            if isinstance(local_model_cfg, dict):
                arch_exe_blob = f"{local_model_cfg.get('arch', '')} {local_model_cfg.get('exe', '')}".lower()
                if "q4_lite" in arch_exe_blob or "q4-lite" in arch_exe_blob:
                    cli_engines = self._query_strata_cli_engines()
                    q4_eng = cli_engines.get("q4_lite")
                    if isinstance(q4_eng, dict) and q4_eng.get("version"):
                        engine_version = str(q4_eng["version"])
                        component_versions["engine"] = engine_version
                        component_versions["engine_family"] = "q4_lite"
                        component_versions["engine_version_source"] = "strata_cli_components_engines"
                        if q4_eng.get("backend"):
                            local_model_cfg["backend"] = str(q4_eng["backend"])
                metadata["strata_local_model_config"] = dict(local_model_cfg)
        if engine_version is None:
            extracted_version = self._extract_engine_version_with_source(
                (
                    ("v1_models_metadata", exact_model_obj),
                    ("model_props", metadata.get("model_props") if isinstance(metadata.get("model_props"), dict) else None),
                    ("vision_props", props_for_vision),
                    ("server_metadata", status_obj),
                    ("strata_metrics", raw_metrics),
                )
            )
            if extracted_version is not None:
                engine_version, engine_version_source = extracted_version
                component_versions["engine"] = engine_version
                component_versions["engine_version_source"] = engine_version_source
        installed_map = self._query_strata_cli_installed_models() if (cli_bin and not api_ok and models_ep_status != "unsupported") else {}
        installed_model_obj = installed_map.get(configured_model) if configured_model else None
        caps, api_ready, api_unavailable_reason = inspect_runtime_capabilities(
            model_id=probe_model_id,
            api_ok=api_ok,
            model_obj=exact_model_obj,
            props=props_for_vision,
            model_props=metadata.get("model_props") if isinstance(metadata.get("model_props"), dict) else None,
            status=status_obj,
            metrics=raw_metrics,
            metrics_checked=metrics_checked,
            vision_capability=vis_cap,
            vision_source=vis_src,
            cli_available=bool(cli_bin),
            installed_model_obj=installed_model_obj,
            engine_version=engine_version,
            local_model_config=local_model_cfg,
            metrics_fetch_diagnostic=metrics_fetch_diag,
            models_endpoint_status=models_ep_status,
        )
        self.capabilities = caps
        if caps.engine_family and caps.engine_family != "unknown":
            component_versions.setdefault("engine_family", caps.engine_family)
            family_source = (caps.capability_sources or {}).get("engine_family")
            if family_source:
                component_versions.setdefault("engine_family_source", family_source)
        if engine_version:
            component_versions["engine"] = engine_version
        metadata["runtime_capabilities"] = caps.to_dict()
        metadata["component_versions"] = dict(component_versions)
        metadata["provider_category"] = classify_provider_category(self.config.api_base_url, caps.provider)
        metadata["api_ready"] = api_ready
        if api_unavailable_reason:
            metadata["api_unavailable_reason"] = api_unavailable_reason
        engine_state, state_detail = self._classify_engine_state(status_obj, reachable=reachable)
        if engine_state in (ENGINE_TERMINATED, ENGINE_FAULT) and state_detail:
            metadata["engine_state_detail"] = state_detail
        safe_url = sanitize_url(self.config.api_base_url)
        if allow_local_probes:
            unreachable_hint = (
                f"Cannot reach {safe_url} ({api_err}). "
                "Verify the active local server URL/port (e.g., Strata, LM Studio, Ollama, or llama.cpp)."
                if not reachable
                else None
            )
        else:
            unreachable_hint = (
                f"Cannot reach {safe_url} ({api_err}). "
                "Verify the remote API base URL, network/proxy route, and endpoint availability."
                if not reachable
                else None
            )
        final_err = (
            state_detail
            if engine_state == ENGINE_TERMINATED
            else (api_unavailable_reason if (reachable and not api_ready and api_unavailable_reason) else (None if reachable else unreachable_hint))
        )
        return ServerInspection(
            reachable=reachable,
            detected_context_tokens=detected_ctx,
            active_model_ids=active_ids,
            supports_tokenize=tok_exact,
            server_metadata=metadata,
            error=final_err,
            engine_version=engine_version,
            engine_state=engine_state,
            component_versions=component_versions,
            vision_capability=vis_cap,
            vision_source=vis_src,
            capabilities=caps,
            api_ready=api_ready,
        )

    @staticmethod
    def _classify_engine_state(status: Optional[Dict[str, Any]], reachable: bool) -> Tuple[str, Optional[str]]:
        if not isinstance(status, dict):
            return (ENGINE_READY, None) if reachable else (ENGINE_REQUEST_FAILED, "Server unreachable")
        err_text = str(status.get("error") or status.get("engine_error") or "").strip()
        blob_parts = [
            str(status.get("state") or ""),
            str(status.get("status") or ""),
            str(status.get("activity") or ""),
            err_text,
            str(status.get("service") or ""),
        ]
        blob = " ".join(blob_parts).lower()
        if any(m in blob for m in _TERMINATED_MARKERS) or status.get("terminated") is True:
            return ENGINE_TERMINATED, (err_text or "Engine terminated after repeated crashes.")
        if "restarting" in blob:
            return ENGINE_RESTARTING, (err_text or "Engine restarting")
        if any(m in blob for m in _FAULT_MARKERS):
            return ENGINE_FAULT, (err_text or "Engine fault detected (not automatically classified as OOM).")
        if any(m in blob for m in _OOM_MARKERS):
            return ENGINE_FAULT, f"Memory exhaustion reported by engine: {err_text}"
        if "starting" in blob or "loading" in blob:
            return ENGINE_STARTING, "Engine starting/loading model"
        if status.get("loaded") is False and err_text:
            return ENGINE_FAULT, err_text
        return ENGINE_READY, None

    def probe_engine_state(self) -> Tuple[str, Optional[str]]:
        for status_url in (f"{self.config.api_base_url}/status", f"{self.config.server_url}/status"):
            st = self._safe_get_json(status_url, timeout=5.0)
            if isinstance(st, dict):
                return self._classify_engine_state(st, reachable=True)
        return ENGINE_REQUEST_FAILED, "Status endpoint unreachable"

    @staticmethod
    def _extract_engine_version_with_source(
        named_sources: Sequence[Tuple[str, Optional[Dict[str, Any]]]],
    ) -> Optional[Tuple[str, str]]:
        """Return an explicit engine version/build and the exact metadata path it came from."""
        for source_name, source in named_sources:
            if not isinstance(source, dict):
                continue
            candidates: List[Tuple[str, Dict[str, Any], Tuple[str, ...]]] = [
                (source_name, source, ("engine_version", "engine_build"))
            ]
            for nested_key in ("meta", "metadata", "engine", "runtime"):
                nested = source.get(nested_key)
                if not isinstance(nested, dict):
                    continue
                keys = (
                    ("engine_version", "engine_build", "version", "build")
                    if nested_key in ("engine", "runtime")
                    else ("engine_version", "engine_build")
                )
                candidates.append((f"{source_name}.{nested_key}", nested, keys))
            for path, candidate, version_keys in candidates:
                for key in version_keys:
                    value = candidate.get(key)
                    if isinstance(value, bool):
                        continue
                    if isinstance(value, (str, int, float)):
                        clean = str(value).strip()
                        if clean and len(clean) <= 96:
                            return clean, f"{path}.{key}"
        return None

    @staticmethod
    def _extract_engine_version_from_metadata(*sources: Optional[Dict[str, Any]]) -> Optional[str]:
        """Backward-compatible value-only wrapper for explicit engine metadata extraction."""
        named = tuple((f"metadata_{index}", source) for index, source in enumerate(sources))
        result = StrataAdapter._extract_engine_version_with_source(named)
        return result[0] if result is not None else None

    def _fetch_strata_native_instance_metrics(self) -> Optional[Dict[str, Any]]:
        """Fallback for Strata Desktop proxies: extract active engine metrics from `/api/native`."""
        native_url = f"{self.config.server_url}/api/native"
        native_data = self._safe_get_json(native_url, timeout=6.0)
        if not isinstance(native_data, dict):
            return None
        instances = native_data.get("instances")
        if not isinstance(instances, list) or not instances:
            return None

        target_model = str(getattr(self.config, "model_name", "") or "").strip().lower()
        default_id = str(native_data.get("defaultId") or "").strip()
        selected: Optional[Dict[str, Any]] = None

        if target_model:
            for inst in instances:
                if not isinstance(inst, dict) or not isinstance(inst.get("metrics"), dict):
                    continue
                candidates = [
                    str(inst.get("apiModelId") or "").strip().lower(),
                    str(inst.get("model") or "").strip().lower(),
                ]
                aliases = inst.get("aliases")
                if isinstance(aliases, list):
                    candidates.extend(str(a or "").strip().lower() for a in aliases)
                if target_model in candidates:
                    selected = inst
                    break

        if selected is None and default_id:
            for inst in instances:
                if (
                    isinstance(inst, dict)
                    and str(inst.get("id") or "").strip() == default_id
                    and isinstance(inst.get("metrics"), dict)
                ):
                    selected = inst
                    break

        if selected is None:
            valid_instances = [
                inst for inst in instances
                if isinstance(inst, dict) and isinstance(inst.get("metrics"), dict)
            ]
            if len(valid_instances) == 1:
                selected = valid_instances[0]

        if not isinstance(selected, dict):
            return None
        metrics = selected.get("metrics")
        if not isinstance(metrics, dict) or not metrics:
            return None
        return dict(metrics)

    def fetch_strata_metrics(self) -> Optional[Dict[str, Any]]:
        if not getattr(self.config, "strata_telemetry_enabled", True):
            self.last_metrics_fetch_diagnostic = self._make_fetch_diag(
                status="unavailable",
                reason="disabled",
                content_type=None,
                http_status=None,
                endpoint="/metrics",
            )
            return None
        allow_local = should_probe_strata_endpoints(
            self.config.api_base_url,
            route_api_via_proxy=bool(getattr(self.config, "route_api_via_proxy", False)),
        )
        prov = str(getattr(self.capabilities, "provider", "unknown") or "unknown").lower()
        if not allow_local or (prov not in ("unknown", "strata", "strata_hotrod")):
            self.last_metrics_fetch_diagnostic = self._make_fetch_diag(
                status="not_applicable",
                reason="remote_endpoint" if not allow_local else f"non_strata_provider:{prov}",
                content_type=None,
                http_status=None,
                endpoint="/metrics",
            )
            return None
        metrics_url = f"{self.config.server_url}/metrics"
        self._last_http_json_diag = None
        data = self._safe_get_json(metrics_url, timeout=6.0)
        primary_diag = getattr(self, "_last_http_json_diag", None)
        if isinstance(data, dict):
            self.last_metrics_fetch_diagnostic = (
                {**primary_diag, "endpoint": "/metrics"}
                if isinstance(primary_diag, dict)
                else self._make_fetch_diag(
                    status="available",
                    reason="ok",
                    content_type="application/json",
                    http_status=200,
                    endpoint="/metrics",
                )
            )
            return data

        # A timed-out or unreachable server cannot serve a useful fallback either.
        # Avoid turning one failed six-second probe into three serial network waits.
        primary_reason = str((primary_diag or {}).get("reason") or "") if isinstance(primary_diag, dict) else ""
        if primary_reason in {"timeout", "connection_error"}:
            self.last_metrics_fetch_diagnostic = {**primary_diag, "endpoint": "/metrics"}
            return None

        # Strata documents Prometheus text on /metrics (Accept: text/plain) and
        # on /metrics/prometheus. Probe only these documented alternatives.
        for prometheus_url in (
            metrics_url,
            f"{self.config.server_url}/metrics/prometheus",
        ):
            parsed = self._safe_get_prometheus(prometheus_url, timeout=6.0)
            prom_diag = getattr(self, "_last_http_prometheus_diag", None)
            if isinstance(parsed, dict):
                self.last_metrics_fetch_diagnostic = (
                    dict(prom_diag) if isinstance(prom_diag, dict) else self._make_fetch_diag(
                        status="available",
                        reason="ok_prometheus",
                        content_type="text/plain",
                        http_status=200,
                        endpoint=urlparse(prometheus_url).path,
                    )
                )
                self.last_metrics_fetch_diagnostic["format"] = "prometheus"
                return parsed

        # Strata Desktop proxies /metrics to its SPA HTML, while exposing the active
        # engine instance's canonical metrics JSON under /api/native -> instances[i].metrics.
        native_metrics = self._fetch_strata_native_instance_metrics()
        if isinstance(native_metrics, dict):
            self.last_metrics_fetch_diagnostic = self._make_fetch_diag(
                status="available",
                reason="ok_native_instance",
                content_type="application/json",
                http_status=200,
                endpoint="/api/native",
            )
            return native_metrics

        # Preserve the original /metrics diagnosis (especially html_proxy_response)
        # when documented fallbacks are unavailable; retain only bounded diagnostics.
        if isinstance(primary_diag, dict):
            self.last_metrics_fetch_diagnostic = {
                **primary_diag,
                "endpoint": "/metrics",
                "fallback_probes": ["/metrics (Accept: text/plain)", "/metrics/prometheus"],
                "fallback_status": str(
                    (getattr(self, "_last_http_prometheus_diag", None) or {}).get("reason") or "unavailable"
                ),
            }
        elif data is not None:
            self.last_metrics_fetch_diagnostic = self._make_fetch_diag(
                status="unavailable",
                reason="invalid_json",
                content_type=None,
                http_status=200,
                endpoint="/metrics",
            )
        else:
            fallback_diag = getattr(self, "_last_http_prometheus_diag", None)
            self.last_metrics_fetch_diagnostic = (
                dict(fallback_diag) if isinstance(fallback_diag, dict) else self._make_fetch_diag(
                    status="unavailable",
                    reason="unavailable",
                    content_type=None,
                    http_status=None,
                    endpoint="/metrics",
                )
            )
        return None
    def fetch_normalized_metrics(self) -> Optional[Dict[str, Any]]:
        """Fetch and normalize `/metrics` JSON defensively (never fails the run)."""
        raw = self.fetch_strata_metrics()
        norm = normalize_strata_metrics(raw) if raw is not None else None
        if norm is not None:
            self.last_normalized_metrics = norm
        return norm
    def scan_model_files(self, target_path: Any, timeout_s: int = 30) -> Dict[str, Any]:
        """
        Explicit user-invoked, read-only diagnostic via `strata scan <path> --output json`.
        Never mutates files, never enables `--verify sha` by default, and never downloads/launches models.
        """
        strata_bin = _resolve_cli_binary("strata")
        if not strata_bin:
            return {
                "ok": False,
                "status": "cli_unavailable",
                "exit_code": None,
                "parse_mode": "none",
                "events_count": 0,
                "found": [],
                "missing": [],
                "optional": [],
                "summary": "Local `strata` CLI executable was not found in PATH.",
                "stderr_preview": "",
                "stdout_preview": "",
            }
        path_str = str(target_path or "").strip()
        if not path_str:
            return {
                "ok": False,
                "status": "invalid_path",
                "exit_code": None,
                "parse_mode": "none",
                "events_count": 0,
                "found": [],
                "missing": [],
                "optional": [],
                "summary": "No model file or folder path was selected for scanning.",
                "stderr_preview": "",
                "stdout_preview": "",
            }
        try:
            proc = subprocess.run(
                [strata_bin, "scan", path_str, "--output", "json"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=max(5, int(timeout_s)),
                encoding="utf-8",
                errors="replace",
            )
            return parse_strata_scan_output(proc.stdout or "", proc.stderr or "", proc.returncode)
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "status": "timeout",
                "exit_code": None,
                "parse_mode": "none",
                "events_count": 0,
                "found": [],
                "missing": [],
                "optional": [],
                "summary": f"`strata scan` timed out after {int(timeout_s)}s.",
                "stderr_preview": "",
                "stdout_preview": "",
            }
        except Exception as err:
            return {
                "ok": False,
                "status": "error",
                "exit_code": None,
                "parse_mode": "none",
                "events_count": 0,
                "found": [],
                "missing": [],
                "optional": [],
                "summary": f"`strata scan` failed: {_sanitize_error(err, self.config.api_key)}",
                "stderr_preview": "",
                "stdout_preview": "",
            }

    # ------------------------------------------------------------------
    # Exact Pre-Flight Token Counting (POST /tokenize + Fallback)
    # ------------------------------------------------------------------
    def count_tokens(self, text: str) -> Tuple[int, bool]:
        allow_local = should_probe_strata_endpoints(
            self.config.api_base_url,
            route_api_via_proxy=bool(getattr(self.config, "route_api_via_proxy", False)),
        )
        if not allow_local:
            return int(len(text) / 3.2) + 128, False
        for tok_url in (f"{self.config.server_url}/tokenize", f"{self.config.api_base_url}/tokenize"):
            try:
                resp = requests.post(
                    tok_url,
                    headers=self._headers,
                    proxies=self._proxies,
                    json={"content": text, "add_special": True},
                    timeout=8,
                )
                if resp.status_code == 200 and resp.content:
                    body = resp.content.decode("utf-8", errors="replace").strip()
                    if body.startswith("{"):
                        data = json.loads(body)
                        tokens = data.get("tokens")
                        if isinstance(tokens, list):
                            return len(tokens) + 32, True
                        if isinstance(data.get("count"), int):
                            return int(data["count"]) + 32, True
            except Exception:
                pass

        return int(len(text) / 3.2) + 128, False

    def wait_until_alive(
        self,
        max_checks: int = 30,
        interval_s: float = 10.0,
        stop_event: Optional[threading.Event] = None,
    ) -> bool:
        for attempt in range(1, max_checks + 1):
            if stop_event and stop_event.is_set():
                return False
            api_ok, _, _ = self._query_api_models()
            if api_ok:
                return True
            self.events.emit(
                EventType.LOG,
                f"[RECONNECT] Waiting for server at {self.config.api_base_url} (check {attempt}/{max_checks})...",
                level="warning",
            )
            deadline = time.time() + interval_s
            while time.time() < deadline:
                if stop_event and stop_event.is_set():
                    return False
                time.sleep(0.25)
        return False

    # ------------------------------------------------------------------
    # Resilient UTF-8 SSE Streaming & Non-Streaming Fallback
    # ------------------------------------------------------------------
    @staticmethod
    def _normalize_tool_arguments(raw_args: Any) -> str:
        if raw_args is None:
            return ""
        if isinstance(raw_args, str):
            return raw_args
        if isinstance(raw_args, (dict, list)):
            return json.dumps(raw_args, ensure_ascii=False)
        return str(raw_args)
    @classmethod
    def _normalize_non_streaming_tool_calls(cls, raw_tool_calls: Any) -> List[Dict[str, Any]]:
        if not isinstance(raw_tool_calls, list):
            return []
        normalized: List[Dict[str, Any]] = []
        for idx, tc in enumerate(raw_tool_calls):
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = str(fn.get("name") or "")
            args_str = cls._normalize_tool_arguments(fn.get("arguments"))
            tc_id = str(tc.get("id") or "").strip() or f"call_{idx}_{int(time.time())}"
            normalized.append(
                {
                    "id": tc_id,
                    "type": str(tc.get("type") or "function"),
                    "function": {"name": name, "arguments": args_str},
                }
            )
        return normalized
    def _raise_for_inline_error_payload(self, err_obj: Any, *, source: str) -> None:
        if isinstance(err_obj, dict):
            msg = str(
                err_obj.get("message")
                or err_obj.get("detail")
                or err_obj.get("type")
                or err_obj.get("code")
                or err_obj
            ).strip()
            code_raw = err_obj.get("code") or err_obj.get("status") or err_obj.get("status_code")
            err_type = str(err_obj.get("type") or "").strip().lower()
        else:
            msg = str(err_obj or "Unknown provider error").strip()
            code_raw = None
            err_type = ""
        safe_msg = redact_secrets(msg, self.config.api_key)
        low = safe_msg.lower()
        if any(m in low for m in _TERMINATED_MARKERS):
            self.last_error_category = "engine_terminated"
            raise EngineTerminatedError(f"Inference engine terminated ({ENGINE_TERMINATED}): {safe_msg}")
        status_int: Optional[int] = None
        if isinstance(code_raw, int):
            status_int = code_raw
        elif isinstance(code_raw, str) and code_raw.isdigit():
            status_int = int(code_raw)
        if (
            status_int in (400, 401, 403, 404, 405, 422)
            or "authentication" in err_type
            or "invalid_api_key" in low
            or "invalid_request" in err_type
        ):
            cat = (
                classify_endpoint_http_error("/chat/completions", status_int, safe_msg)["category"]
                if status_int is not None
                else "bad_request"
            )
            self.last_error_category = cat
            raise NonRetryableAPIError(f"Provider error in {source} ({cat}): {safe_msg}")
        self.last_error_category = "stream_error"
        raise StreamProtocolError(f"Provider error in {source}: {safe_msg}")
    def _consume_sse_lines(
        self,
        lines_iter: Any,
        start_ts: float,
        *,
        stop_event: Optional[threading.Event] = None,
        thought_watchdog_max_chars: int = 0,
        close_fn: Optional[Any] = None,
    ) -> Tuple[Dict[str, Any], str, Dict[str, Any], Dict[str, Any], bool]:
        reasoning_parts: List[str] = []
        content_parts: List[str] = []
        think_splitter = _InlineThinkSplitter()
        # Preserve independent multi-tool-call identity even when `index` is omitted or reused with distinct IDs.
        tool_calls_slots: List[Dict[str, Any]] = []
        tool_call_sort_keys: List[Tuple[int, int]] = []
        index_to_slot: Dict[int, int] = {}
        id_to_slot: Dict[str, int] = {}
        slot_has_explicit_id: Dict[int, bool] = {}
        last_slot: Optional[int] = None
        finish_reason = "stop"
        saw_finish_reason = False
        saw_done = False
        valid_chunks = 0
        malformed_chunks = 0
        usage_data: Dict[str, Any] = {}
        timings_data: Dict[str, Any] = {}
        last_heartbeat = time.time()
        was_stopped = False
        r_chars_live = 0
        for raw_item in lines_iter:
            if stop_event and stop_event.is_set():
                was_stopped = True
                break
            if not raw_item:
                continue
            if isinstance(raw_item, bytes):
                line = raw_item.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw_item).strip()
            if not line or line.startswith(":"):
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str:
                continue
            if data_str == "[DONE]":
                saw_done = True
                break
            try:
                chunk = json.loads(data_str)
            except Exception:
                malformed_chunks += 1
                continue
            if not isinstance(chunk, dict):
                malformed_chunks += 1
                continue
            if chunk.get("error"):
                self._raise_for_inline_error_payload(chunk["error"], source="SSE stream")
            valid_chunks += 1
            if chunk.get("usage"):
                usage_data = chunk["usage"]
            if chunk.get("timings"):
                timings_data = chunk["timings"]
            choices = chunk.get("choices") or []
            if not choices:
                continue
            choice = choices[0] if isinstance(choices[0], dict) else {}
            if choice.get("finish_reason"):
                finish_reason = str(choice["finish_reason"])
                saw_finish_reason = True
            delta = choice.get("delta") or {}
            if not isinstance(delta, dict):
                delta = {}
            r_delta = (
                delta.get("reasoning_content")
                or delta.get("reasoning")
                or delta.get("thinking")
            )
            if isinstance(r_delta, str) and r_delta:
                reasoning_parts.append(r_delta)
                r_chars_live += len(r_delta)
                self.events.emit(EventType.THINKING_DELTA, r_delta)
            c_delta = delta.get("content")
            if isinstance(c_delta, str) and c_delta:
                r_inline, c_clean = think_splitter.feed(c_delta)
                if r_inline:
                    reasoning_parts.append(r_inline)
                    r_chars_live += len(r_inline)
                    self.events.emit(EventType.THINKING_DELTA, r_inline)
                if c_clean:
                    content_parts.append(c_clean)
                    self.events.emit(EventType.CONTENT_DELTA, c_clean)
            if delta.get("tool_calls") and isinstance(delta.get("tool_calls"), list):
                for tc_delta in delta["tool_calls"]:
                    if not isinstance(tc_delta, dict):
                        continue
                    raw_idx = tc_delta.get("index")
                    has_idx = raw_idx is not None
                    idx_int: Optional[int] = None
                    if has_idx:
                        try:
                            idx_int = int(raw_idx)
                        except (TypeError, ValueError):
                            has_idx = False
                            idx_int = None
                    raw_id = tc_delta.get("id")
                    tc_id = str(raw_id).strip() if raw_id else ""
                    fn_delta = tc_delta.get("function") if isinstance(tc_delta.get("function"), dict) else {}
                    fn_name_delta = fn_delta.get("name") if isinstance(fn_delta.get("name"), str) else ""
                    slot: Optional[int] = None
                    if tc_id and tc_id in id_to_slot:
                        slot = id_to_slot[tc_id]
                    elif has_idx and idx_int is not None and idx_int in index_to_slot:
                        cand_slot = index_to_slot[idx_int]
                        if (
                            tc_id
                            and slot_has_explicit_id.get(cand_slot, False)
                            and tool_calls_slots[cand_slot]["id"] != tc_id
                        ):
                            # Provider reused the same index for a distinct tool_call id; isolate as new slot.
                            slot = None
                        else:
                            slot = cand_slot
                            if tc_id:
                                tool_calls_slots[slot]["id"] = tc_id
                                id_to_slot[tc_id] = slot
                                slot_has_explicit_id[slot] = True
                    elif (not has_idx) and (not tc_id) and last_slot is not None:
                        prev_fn = tool_calls_slots[last_slot]["function"]
                        prev_args_complete = False
                        if prev_fn["arguments"]:
                            try:
                                json.loads(prev_fn["arguments"])
                                prev_args_complete = True
                            except Exception:
                                prev_args_complete = False
                        if fn_name_delta and prev_fn["name"] and prev_args_complete:
                            slot = None
                        else:
                            slot = last_slot
                    if slot is None:
                        slot = len(tool_calls_slots)
                        assigned_id = tc_id or f"call_{slot}_{int(time.time())}"
                        tool_calls_slots.append(
                            {
                                "id": assigned_id,
                                "type": str(tc_delta.get("type") or "function"),
                                "function": {"name": "", "arguments": ""},
                            }
                        )
                        sort_primary = idx_int if (has_idx and idx_int is not None) else (1_000_000 + slot)
                        tool_call_sort_keys.append((sort_primary, slot))
                        slot_has_explicit_id[slot] = bool(tc_id)
                        if tc_id:
                            id_to_slot[tc_id] = slot
                        if has_idx and idx_int is not None and idx_int not in index_to_slot:
                            index_to_slot[idx_int] = slot
                    if fn_name_delta:
                        tool_calls_slots[slot]["function"]["name"] += fn_name_delta
                    if "arguments" in fn_delta and fn_delta.get("arguments") is not None:
                        raw_a = fn_delta.get("arguments")
                        if isinstance(raw_a, str):
                            tool_calls_slots[slot]["function"]["arguments"] += raw_a
                        elif isinstance(raw_a, (dict, list)):
                            serialized = json.dumps(raw_a, ensure_ascii=False)
                            if not tool_calls_slots[slot]["function"]["arguments"]:
                                tool_calls_slots[slot]["function"]["arguments"] = serialized
                            else:
                                tool_calls_slots[slot]["function"]["arguments"] += serialized
                        else:
                            tool_calls_slots[slot]["function"]["arguments"] += str(raw_a)
                    last_slot = slot
            if (
                thought_watchdog_max_chars > 0
                and not content_parts
                and not tool_calls_slots
                and r_chars_live >= thought_watchdog_max_chars
            ):
                finish_reason = "thought_watchdog"
                self.events.emit(
                    EventType.LOG,
                    f"[WATCHDOG] Reasoning reached {r_chars_live:,} chars (limit {thought_watchdog_max_chars:,}) "
                    "with 0 output and 0 tool calls; interrupting stream cleanly to redirect model.",
                    level="warning",
                )
                if close_fn is not None:
                    try:
                        close_fn()
                    except Exception:
                        pass
                break
            now = time.time()
            if now - last_heartbeat >= 20.0:
                r_chars = sum(len(p) for p in reasoning_parts)
                c_chars = sum(len(p) for p in content_parts)
                arg_chars = sum(
                    len((tc.get("function") or {}).get("arguments") or "")
                    for tc in tool_calls_slots
                )
                self.events.emit(
                    EventType.LOG,
                    f"  [STREAMING {now - start_ts:.0f}s] Thought: {r_chars} chars | "
                    f"Output: {c_chars} chars | ToolCalls: {len(tool_calls_slots)} (Args: {arg_chars} chars)",
                )
                last_heartbeat = now
        r_tail, c_tail = think_splitter.flush()
        if r_tail:
            reasoning_parts.append(r_tail)
            self.events.emit(EventType.THINKING_DELTA, r_tail)
        if c_tail:
            content_parts.append(c_tail)
            self.events.emit(EventType.CONTENT_DELTA, c_tail)
        # Distinguish legitimately completed streams from empty, malformed, or truncated streams.
        if not was_stopped and finish_reason != "thought_watchdog":
            if valid_chunks == 0:
                raise StreamProtocolError(
                    f"SSE stream ended without any valid completion chunks (malformed_chunks={malformed_chunks})."
                )
            if not saw_done and not saw_finish_reason:
                raise StreamProtocolError(
                    "SSE stream truncated prematurely before finish_reason or [DONE] marker."
                )
        content_str = "".join(content_parts)
        has_tools = len(tool_calls_slots) > 0
        assembled_msg: Dict[str, Any] = {
            "role": "assistant",
            "content": content_str if (content_str or not has_tools) else None,
        }
        if reasoning_parts:
            assembled_msg["reasoning_content"] = "".join(reasoning_parts)
        if has_tools:
            ordered_indices = [
                slot for _, slot in sorted(tool_call_sort_keys, key=lambda pair: pair)
            ]
            assembled_msg["tool_calls"] = [tool_calls_slots[i] for i in ordered_indices]
        return assembled_msg, finish_reason, usage_data, timings_data, was_stopped
    def _consume_sse_stream(
        self,
        resp: requests.Response,
        start_ts: float,
        stop_event: Optional[threading.Event] = None,
        thought_watchdog_max_chars: int = 0,
    ) -> Tuple[Dict[str, Any], str, Dict[str, Any], Dict[str, Any], bool]:
        return self._consume_sse_lines(
            resp.iter_lines(decode_unicode=False),
            start_ts,
            stop_event=stop_event,
            thought_watchdog_max_chars=thought_watchdog_max_chars,
            close_fn=resp.close,
        )

    def _is_verified_strata_qwen4_runtime(self) -> bool:
        """True only when connected provider is verified Strata and authoritative engine_family is qwen4."""
        return (
            self.capabilities.provider in ("strata", "strata_hotrod")
            and self.capabilities.engine_family == "qwen4"
        )
    def _resolve_qwen4_sampling_payload(
        self,
        effective_reasoning_effort: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        """
        Resolve opt-in Qwen4 Thinking-mode sampling overrides strictly scoped to verified Strata Qwen4 runtimes.
        Never mutates global temperature or sends extra keys to non-Qwen4 / non-Strata providers.
        When `effective_reasoning_effort == 'none'`, built-in Thinking-mode defaults are skipped while explicit
        user-provided `sampling_overrides` remain preserved.
        """
        use_profile = bool(getattr(self.config, "qwen4_sampling_profile", False))
        explicit_overrides = normalize_sampling_overrides(getattr(self.config, "sampling_overrides", None))
        if not use_profile and not explicit_overrides:
            return {}, None
        if not self._is_verified_strata_qwen4_runtime():
            return {}, (
                f"provider={self.capabilities.provider}, engine_family={self.capabilities.engine_family}"
            )
        merged: Dict[str, Any] = {}
        skip_reason: Optional[str] = None
        if use_profile:
            if effective_reasoning_effort == "none":
                skip_reason = "thinking_disabled_none"
            else:
                merged.update(QWEN4_THINKING_SAMPLING_DEFAULTS)
        if explicit_overrides:
            merged.update(explicit_overrides)
        return merged, skip_reason
    def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        max_tokens: int,
        tools_schema: Optional[List[Dict[str, Any]]] = None,
        stream: bool = True,
        stop_event: Optional[threading.Event] = None,
        allow_thought_watchdog: bool = True,
        reasoning_effort: Optional[str] = None,
        reasoning_budget_tokens: Optional[int] = None,
        force_reasoning_params: bool = False,
        allow_text_tool_fallback: bool = True,
    ) -> ChatCompletionResult:
        req_reasoning_effort = normalize_reasoning_effort(reasoning_effort)
        req_reasoning_budget = normalize_reasoning_budget_tokens(reasoning_budget_tokens)
        if (
            req_reasoning_effort is not None
            and req_reasoning_budget is not None
            and self._is_verified_strata_qwen4_runtime()
        ):
            raise ValueError(
                f"Incompatible Qwen4 reasoning configuration for model '{self.config.model_name or 'active'}': "
                f"both reasoning_effort={req_reasoning_effort!r} and reasoning_budget_tokens={req_reasoning_budget!r} "
                "are effectively set. Qwen4 does not allow combining reasoning_effort with a reasoning token budget; "
                "clear one setting (set reasoning_effort to 'inherit'/None or reasoning_budget_tokens to None) in global or phase settings."
            )
        send_reasoning_effort: Optional[str] = None
        send_reasoning_budget: Optional[int] = None
        if req_reasoning_effort is not None:
            eff_cap = self.capabilities.get_capability("reasoning_effort")
            qwen4_opt_in_allowed = (
                eff_cap == CAPABILITY_UNKNOWN
                and bool(getattr(self.config, "strata_qwen4_effort_opt_in", False))
                and self._is_verified_strata_qwen4_runtime()
            )
            if (
                eff_cap == CAPABILITY_SUPPORTED
                or (eff_cap == CAPABILITY_UNKNOWN and force_reasoning_params)
                or qwen4_opt_in_allowed
            ):
                send_reasoning_effort = req_reasoning_effort
            else:
                self.events.emit(
                    EventType.LOG,
                    f"[ADAPTER] Omitting `reasoning_effort={req_reasoning_effort}` for model "
                    f"'{self.config.model_name or 'active'}' at {self.config.api_base_url} "
                    f"(capability={eff_cap}).",
                    data={"field": "reasoning_effort", "capability": eff_cap},
                    level="warning",
                )
        if req_reasoning_budget is not None:
            bud_cap = self.capabilities.get_capability("reasoning_budget")
            if bud_cap == CAPABILITY_SUPPORTED or (bud_cap == CAPABILITY_UNKNOWN and force_reasoning_params):
                send_reasoning_budget = req_reasoning_budget
            else:
                self.events.emit(
                    EventType.LOG,
                    f"[ADAPTER] Omitting `reasoning_budget_tokens={req_reasoning_budget}` for model "
                    f"'{self.config.model_name or 'active'}' at {self.config.api_base_url} "
                    f"(capability={bud_cap}).",
                    data={"field": "reasoning_budget_tokens", "capability": bud_cap},
                    level="warning",
                )
        qwen4_sampling_payload, sampling_skip_reason = self._resolve_qwen4_sampling_payload(
            effective_reasoning_effort=req_reasoning_effort
        )
        if sampling_skip_reason == "thinking_disabled_none":
            self.events.emit(
                EventType.LOG,
                f"[ADAPTER] Skipping automatic Qwen4 Thinking sampling defaults for model "
                f"'{self.config.model_name or 'active'}' because effective reasoning_effort='none' explicitly disables thinking.",
                data={"field": "qwen4_sampling_profile", "reason": sampling_skip_reason},
                level="info",
            )
        elif sampling_skip_reason is not None:
            self.events.emit(
                EventType.LOG,
                f"[ADAPTER] Omitting Qwen4-scoped sampling overrides for model "
                f"'{self.config.model_name or 'active'}' at {self.config.api_base_url} "
                f"({sampling_skip_reason}).",
                data={"field": "sampling_overrides", "reason": sampling_skip_reason},
                level="warning",
            )
        self.last_error_category = None
        include_stream_options = (
            stream and self.capabilities.get_capability("stream_options") != CAPABILITY_UNSUPPORTED
        )
        include_seed = (
            self.config.seed is not None
            and self.capabilities.get_capability("seed") != CAPABILITY_UNSUPPORTED
        )
        use_max_completion_tokens = (
            self.capabilities.get_capability("max_completion_tokens") == CAPABILITY_SUPPORTED
            and self.capabilities.get_capability("max_tokens") == CAPABILITY_UNSUPPORTED
        )
        include_tools = bool(tools_schema and self.config.tool_protocol in ("auto", "native"))
        if (
            include_tools
            and self.config.tool_protocol == "auto"
            and allow_text_tool_fallback
            and self.capabilities.get_capability("tool_calls") == CAPABILITY_UNSUPPORTED
        ):
            include_tools = False
        retried_compat_params: set[str] = set()
        allow_local_recovery_probes = should_probe_strata_endpoints(
            self.config.api_base_url,
            route_api_via_proxy=bool(getattr(self.config, "route_api_via_proxy", False)),
        )
        retries_used = 0
        last_err: Optional[Exception] = None
        send_messages = messages
        vision_stripped = 0
        vision_fallback_reason: Optional[str] = None
        vision_fallback_attempted = False
        decode_fallback_attempted = False
        vision_500_shrink_attempted = False
        vision_500_omit_attempted = False

        from lapo.core.multimodal import (
            downscale_message_images_for_retry,
            has_image_attachments,
            sanitize_messages_for_text_only,
        )

        if self.vision_capability == VISION_UNAVAILABLE and has_image_attachments(messages):
            send_messages, vision_stripped = sanitize_messages_for_text_only(
                messages,
                reason=f"Model '{self.config.model_name}' does not support vision ({self.vision_source or 'metadata'})",
            )
            vision_fallback_reason = "vision_unavailable"
            self.events.emit(
                EventType.LOG,
                f"[VISION UNAVAILABLE] Active model '{self.config.model_name}' lacks vision support "
                f"({self.vision_source or 'metadata'}). Omitted {vision_stripped} image(s) from API payload "
                "and continuing remaining phases (original images preserved in journal.json for resume).",
                data={"vision_capability": VISION_UNAVAILABLE, "stripped_images": vision_stripped},
                level="error",
            )

        attempt = 0
        while attempt < max(1, int(self.config.max_api_retries)):
            attempt += 1
            if stop_event and stop_event.is_set():
                return ChatCompletionResult(
                    message={"role": "assistant", "content": ""},
                    finish_reason="stopped",
                    was_stopped=True,
                )

            payload: Dict[str, Any] = {
                "model": self.config.model_name,
                "messages": send_messages,
                "temperature": self.config.temperature,
                "stream": stream,
            }
            if use_max_completion_tokens:
                payload["max_completion_tokens"] = max_tokens
            else:
                payload["max_tokens"] = max_tokens
            if include_seed and self.config.seed is not None:
                payload["seed"] = int(self.config.seed)
            if qwen4_sampling_payload:
                payload.update(qwen4_sampling_payload)
            if include_stream_options and stream:
                payload["stream_options"] = {"include_usage": True}
            if include_tools and tools_schema:
                payload["tools"] = tools_schema
                payload["tool_choice"] = "auto"
            if send_reasoning_effort is not None:
                payload["reasoning_effort"] = send_reasoning_effort
            if send_reasoning_budget is not None:
                payload["reasoning_budget_tokens"] = send_reasoning_budget

            start_ts = time.time()
            try:
                self.events.emit(
                    EventType.STATUS,
                    f"Requesting '{self.config.model_name}' (Attempt {attempt}/{self.config.max_api_retries}, MaxGen: {max_tokens})",
                )
                with requests.post(
                    f"{self.config.api_base_url}/chat/completions",
                    headers={
                        **self._headers,
                        "Accept": "text/event-stream, application/json",
                        "Connection": "keep-alive",
                    },
                    proxies=self._proxies,
                    json=payload,
                    stream=stream,
                    timeout=(self.config.connect_timeout_s, self.config.read_timeout_s),
                ) as resp:
                    if resp.status_code in (401, 403, 404, 405, 501):
                        raw_det = resp.content or b""
                        det_detail = redact_secrets(
                            self._extract_http_error_detail(raw_det, resp.status_code),
                            self.config.api_key,
                        )
                        err_info = classify_endpoint_http_error(
                            "/chat/completions", resp.status_code, det_detail
                        )
                        cat = err_info["category"]
                        self.last_error_category = cat
                        self.events.emit(
                            EventType.LOG,
                            f"[ADAPTER ERROR] Non-retryable HTTP {resp.status_code} ({cat}): {det_detail}",
                            data={"http_status": resp.status_code, "error_kind": cat},
                            level="error",
                        )
                        raise NonRetryableAPIError(
                            f"Non-retryable HTTP {resp.status_code} ({cat}): {det_detail}"
                        )
                    if resp.status_code == 429:
                        raw_429 = resp.content or b""
                        det_429 = redact_secrets(
                            self._extract_http_error_detail(raw_429, 429),
                            self.config.api_key,
                        )
                        self.last_error_category = "rate_limited"
                        last_err = requests.exceptions.HTTPError(
                            f"429 Too Many Requests: {det_429}", response=resp
                        )
                        retries_used += 1
                        wait_s = parse_retry_after_seconds(
                            getattr(resp, "headers", None),
                            default_s=float(self.config.retry_backoff_s),
                            max_s=120.0,
                        )
                        if wait_s is None:
                            wait_s = float(self.config.retry_backoff_s)
                        self.events.emit(
                            EventType.LOG,
                            f"[ADAPTER RATE LIMIT] HTTP 429 (Attempt {attempt}/{self.config.max_api_retries}): "
                            f"{det_429}. Waiting {wait_s:.1f}s (Retry-After) without extra probe calls.",
                            data={"http_status": 429, "error_kind": "rate_limited", "wait_s": wait_s},
                            level="warning",
                        )
                        if attempt < self.config.max_api_retries:
                            deadline = time.time() + wait_s
                            while time.time() < deadline:
                                if stop_event and stop_event.is_set():
                                    return ChatCompletionResult(
                                        message={"role": "assistant", "content": ""},
                                        finish_reason="stopped",
                                        retries_used=retries_used,
                                        was_stopped=True,
                                    )
                                time.sleep(min(0.25, max(0.01, deadline - time.time())))
                            continue
                        break
                    if resp.status_code in (400, 422):
                        raw_4xx = resp.content or b""
                        body_preview = raw_4xx[:600].decode("utf-8", errors="replace").lower()
                        if any(m in body_preview for m in _TERMINATED_MARKERS):
                            detail_term = redact_secrets(
                                self._extract_http_error_detail(raw_4xx, resp.status_code),
                                self.config.api_key,
                            )
                            self.last_error_category = "engine_terminated"
                            self.events.emit(
                                EventType.ERROR,
                                f"[ADAPTER FATAL] Engine state={ENGINE_TERMINATED}: {detail_term}",
                                level="error",
                            )
                            raise EngineTerminatedError(
                                f"Inference engine terminated ({ENGINE_TERMINATED}): {detail_term}"
                            )
                        had_imgs = has_image_attachments(send_messages)
                        err_kind, err_detail = self._classify_http_4xx_error(
                            resp.status_code, raw_4xx, had_images=had_imgs
                        )
                        err_detail = redact_secrets(err_detail, self.config.api_key)
                        rejected_param = detect_rejected_optional_param(
                            resp.status_code,
                            err_detail,
                            sent_payload_keys=payload.keys(),
                            tool_protocol=self.config.tool_protocol,
                            text_tools_supported=allow_text_tool_fallback,
                        )
                        if rejected_param and rejected_param not in retried_compat_params:
                            retried_compat_params.add(rejected_param)
                            attempt = max(0, attempt - 1)
                            if rejected_param == "stream_options":
                                include_stream_options = False
                                self.capabilities.set_capability(
                                    "stream_options",
                                    CAPABILITY_UNSUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.events.emit(
                                    EventType.LOG,
                                    "[ADAPTER] Server rejected `stream_options`; retrying without it.",
                                    level="warning",
                                )
                                continue
                            if rejected_param == "seed":
                                include_seed = False
                                self.capabilities.set_capability(
                                    "seed",
                                    CAPABILITY_UNSUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.events.emit(
                                    EventType.LOG,
                                    "[ADAPTER] Server rejected optional `seed`; retrying once without it.",
                                    level="warning",
                                )
                                continue
                            if rejected_param == "reasoning_effort":
                                send_reasoning_effort = None
                                self.capabilities.set_capability(
                                    "reasoning_effort",
                                    CAPABILITY_UNSUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.events.emit(
                                    EventType.LOG,
                                    "[ADAPTER] Server rejected optional `reasoning_effort`; retrying once without it.",
                                    level="warning",
                                )
                                continue
                            if rejected_param == "reasoning_budget_tokens":
                                send_reasoning_budget = None
                                self.capabilities.set_capability(
                                    "reasoning_budget",
                                    CAPABILITY_UNSUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.events.emit(
                                    EventType.LOG,
                                    "[ADAPTER] Server rejected optional `reasoning_budget_tokens`; retrying once without it.",
                                    level="warning",
                                )
                                continue
                            if rejected_param == "max_tokens_to_max_completion_tokens":
                                use_max_completion_tokens = True
                                self.capabilities.set_capability(
                                    "max_tokens",
                                    CAPABILITY_UNSUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.capabilities.set_capability(
                                    "max_completion_tokens",
                                    CAPABILITY_SUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.events.emit(
                                    EventType.LOG,
                                    "[ADAPTER] Server requested `max_completion_tokens` instead of `max_tokens`; retrying once.",
                                    level="warning",
                                )
                                continue
                            if rejected_param == "tools_auto_fallback":
                                include_tools = False
                                self.capabilities.set_capability(
                                    "tool_calls",
                                    CAPABILITY_UNSUPPORTED,
                                    f"http_{resp.status_code}",
                                    method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                                )
                                self.events.emit(
                                    EventType.LOG,
                                    "[ADAPTER] Native tools rejected in `auto` mode; falling back to text-tool protocol for this request.",
                                    level="warning",
                                )
                                continue
                        if err_kind == "vision_rejected" and had_imgs and not vision_fallback_attempted:
                            vision_fallback_attempted = True
                            self.vision_capability = VISION_UNAVAILABLE
                            self.vision_source = f"runtime_http_{resp.status_code}_rejected"
                            self.capabilities.set_capability(
                                "vision",
                                CAPABILITY_UNSUPPORTED,
                                self.vision_source,
                                method=CAPABILITY_METHOD_RUNTIME_REJECTED,
                            )
                            send_messages, vision_stripped = sanitize_messages_for_text_only(
                                messages,
                                reason=f"Server rejected image input (HTTP {resp.status_code}: {err_detail})",
                            )
                            vision_fallback_reason = "vision_rejected"
                            attempt = max(0, attempt - 1)
                            self.events.emit(
                                EventType.LOG,
                                f"[VISION UNAVAILABLE] Model '{self.config.model_name}' rejected image input "
                                f"(HTTP {resp.status_code}: {err_detail}). Skipped visual test ({vision_stripped} image(s) "
                                "omitted from API copy; journal preserved) and continuing non-visual execution.",
                                data={
                                    "vision_capability": VISION_UNAVAILABLE,
                                    "stripped_images": vision_stripped,
                                    "http_status": resp.status_code,
                                },
                                level="error",
                            )
                            continue
                        if err_kind == "image_decode_error" and had_imgs and not decode_fallback_attempted:
                            decode_fallback_attempted = True
                            send_messages, vision_stripped = sanitize_messages_for_text_only(
                                messages,
                                reason=f"Image decode error (HTTP {resp.status_code}: {err_detail})",
                            )
                            vision_fallback_reason = "image_decode_error"
                            attempt = max(0, attempt - 1)
                            self.events.emit(
                                EventType.LOG,
                                f"[IMAGE DECODE ERROR] Server could not decode attached image "
                                f"(HTTP {resp.status_code}: {err_detail}). Omitted corrupted image without "
                                "disabling vision capability; notifying model to fix/regenerate the image.",
                                data={
                                    "error_kind": "image_decode_error",
                                    "stripped_images": vision_stripped,
                                    "http_status": resp.status_code,
                                },
                                level="error",
                            )
                            continue
                        self.last_error_category = err_kind
                        self.events.emit(
                            EventType.LOG,
                            f"[ADAPTER ERROR] Non-retryable HTTP {resp.status_code} ({err_kind}): {err_detail}",
                            data={"http_status": resp.status_code, "error_kind": err_kind},
                            level="error",
                        )
                        raise NonRetryableAPIError(
                            f"Non-retryable HTTP {resp.status_code} ({err_kind}): {err_detail}"
                        )
                    if resp.status_code in (413, 500, 502, 503) and has_image_attachments(send_messages):
                        raw_5xx = resp.content or b""
                        body_5xx_low = raw_5xx[:600].decode("utf-8", errors="replace").lower()
                        if any(m in body_5xx_low for m in _TERMINATED_MARKERS):
                            detail_term = redact_secrets(
                                self._extract_http_error_detail(raw_5xx, resp.status_code),
                                self.config.api_key,
                            )
                            self.last_error_category = "engine_terminated"
                            self.events.emit(
                                EventType.ERROR,
                                f"[ADAPTER FATAL] Engine state={ENGINE_TERMINATED}: {detail_term}",
                                level="error",
                            )
                            raise EngineTerminatedError(
                                f"Inference engine terminated ({ENGINE_TERMINATED}): {detail_term}"
                            )
                        detail_5xx = redact_secrets(
                            self._extract_http_error_detail(raw_5xx, resp.status_code),
                            self.config.api_key,
                        )
                        if not vision_500_shrink_attempted:
                            vision_500_shrink_attempted = True
                            shrunk_msgs, shrunk_cnt, bytes_saved = downscale_message_images_for_retry(
                                send_messages,
                                max_dim=768,
                                jpeg_quality=75,
                            )
                            if shrunk_cnt > 0 and bytes_saved > 0:
                                send_messages = shrunk_msgs
                                attempt = max(0, attempt - 1)
                                self.events.emit(
                                    EventType.LOG,
                                    f"[VISION RECOVERY] Server returned HTTP {resp.status_code} with attached "
                                    f"image(s) ({detail_5xx}). Auto-downscaled {shrunk_cnt} image(s) "
                                    f"(saved {bytes_saved:,} B) and retrying immediately.",
                                    data={
                                        "http_status": resp.status_code,
                                        "shrunk_images": shrunk_cnt,
                                        "bytes_saved": bytes_saved,
                                    },
                                    level="warning",
                                )
                                continue
                        if not vision_500_omit_attempted:
                            vision_500_omit_attempted = True
                            send_messages, vision_stripped = sanitize_messages_for_text_only(
                                messages,
                                reason=(
                                    f"Server returned HTTP {resp.status_code} on heavy vision payload "
                                    f"({detail_5xx}); attach fewer or smaller images if retrying inspect_image"
                                ),
                            )
                            vision_fallback_reason = "vision_payload_server_error"
                            attempt = max(0, attempt - 1)
                            self.events.emit(
                                EventType.LOG,
                                f"[VISION RECOVERY] Server returned HTTP {resp.status_code} on vision request "
                                f"({detail_5xx}). Omitted {vision_stripped} image(s) from this retry without "
                                "disabling vision capability so the session recovers cleanly.",
                                data={
                                    "http_status": resp.status_code,
                                    "error_kind": "vision_payload_server_error",
                                    "stripped_images": vision_stripped,
                                },
                                level="warning",
                            )
                            continue
                    resp.raise_for_status()
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    used_sse_stream = False
                    if stream and "text/event-stream" in ctype:
                        used_sse_stream = True
                        wd_limit = (
                            int(getattr(self.config, "thought_watchdog_max_chars", 0))
                            if (allow_thought_watchdog and getattr(self.config, "thought_watchdog_enabled", False))
                            else 0
                        )
                        msg, finish_reason, usage, timings, stopped = self._consume_sse_stream(
                            resp,
                            start_ts,
                            stop_event=stop_event,
                            thought_watchdog_max_chars=wd_limit,
                        )
                    else:
                        raw_body_text = resp.content.decode("utf-8", errors="replace").strip()
                        if stream and (
                            "text/event-stream" in ctype
                            or raw_body_text.startswith(("data:", ":", "event:"))
                            or "\ndata:" in raw_body_text
                        ):
                            used_sse_stream = True
                            wd_limit = (
                                int(getattr(self.config, "thought_watchdog_max_chars", 0))
                                if (allow_thought_watchdog and getattr(self.config, "thought_watchdog_enabled", False))
                                else 0
                            )
                            msg, finish_reason, usage, timings, stopped = self._consume_sse_lines(
                                raw_body_text.splitlines(),
                                start_ts,
                                stop_event=stop_event,
                                thought_watchdog_max_chars=wd_limit,
                            )
                        else:
                            data = json.loads(raw_body_text)
                            if not isinstance(data, dict):
                                raise StreamProtocolError("Non-streaming response is not a JSON object.")
                            if data.get("error"):
                                self._raise_for_inline_error_payload(data["error"], source="JSON response")
                            choices = data.get("choices")
                            if not isinstance(choices, list) or not choices:
                                raise StreamProtocolError("API returned completion response with no choices.")
                            choice = choices[0] if isinstance(choices[0], dict) else {}
                            raw_msg = choice.get("message")
                            msg = dict(raw_msg) if isinstance(raw_msg, dict) else {"role": "assistant", "content": ""}
                            if "tool_calls" in msg and msg["tool_calls"]:
                                msg["tool_calls"] = self._normalize_non_streaming_tool_calls(msg["tool_calls"])
                            finish_reason = str(choice.get("finish_reason") or "stop")
                            usage = data.get("usage") or {}
                            timings = data.get("timings") or {}
                            stopped = False
                            r_text = (
                                msg.get("reasoning_content")
                                or msg.get("reasoning")
                                or msg.get("thinking")
                                or ""
                            )
                            raw_content = msg.get("content") or ""
                            if not r_text and isinstance(raw_content, str) and raw_content:
                                sp = _InlineThinkSplitter()
                                r1, c1 = sp.feed(raw_content)
                                r2, c2 = sp.flush()
                                if r1 or r2:
                                    r_text = r1 + r2
                                    raw_content = c1 + c2
                                    msg["content"] = raw_content
                            if isinstance(r_text, str) and r_text:
                                msg["reasoning_content"] = r_text
                                self.events.emit(EventType.THINKING_DELTA, r_text)
                            if isinstance(raw_content, str) and raw_content:
                                self.events.emit(EventType.CONTENT_DELTA, raw_content)
                elapsed = time.time() - start_ts
                self.capabilities.set_capability(
                    "chat_completions",
                    CAPABILITY_SUPPORTED,
                    "/chat/completions",
                    method=CAPABILITY_METHOD_VERIFIED,
                )
                if stream and "text/event-stream" in ctype:
                    self.capabilities.set_capability(
                        "streaming",
                        CAPABILITY_SUPPORTED,
                        "/chat/completions",
                        method=CAPABILITY_METHOD_VERIFIED,
                    )
                wd_fired = finish_reason == "thought_watchdog"
                return ChatCompletionResult(
                    message=msg,
                    finish_reason=finish_reason,
                    usage=usage,
                    timings=timings,
                    elapsed_s=elapsed,
                    retries_used=retries_used,
                    was_stopped=stopped,
                    watchdog_triggered=wd_fired,
                    watchdog_reason="Reasoning exceeded watchdog limit without output/tool call" if wd_fired else None,
                    engine_state=ENGINE_READY,
                    vision_stripped_images=vision_stripped,
                    vision_fallback_reason=vision_fallback_reason,
                )

            except (
                requests.exceptions.Timeout,
                requests.exceptions.ConnectionError,
                requests.exceptions.ChunkedEncodingError,
                requests.exceptions.HTTPError,
                json.JSONDecodeError,
            ) as err:
                elapsed = time.time() - start_ts
                last_err = err
                retries_used += 1
                safe_err = _sanitize_error(err, self.config.api_key)
                err_body = ""
                if isinstance(err, requests.exceptions.HTTPError) and err.response is not None:
                    try:
                        err_body = err.response.content[:400].decode("utf-8", errors="replace").lower()
                    except Exception:
                        err_body = ""
                if any(m in safe_err.lower() or m in err_body for m in _TERMINATED_MARKERS):
                    self.events.emit(
                        EventType.ERROR,
                        f"[ADAPTER FATAL] Engine state={ENGINE_TERMINATED}: {safe_err}",
                        level="error",
                    )
                    raise EngineTerminatedError(f"Inference engine terminated ({ENGINE_TERMINATED}): {safe_err}") from err
                if isinstance(err, requests.exceptions.Timeout):
                    self.last_error_category = "request_timeout"
                elif isinstance(err, requests.exceptions.ConnectionError):
                    self.last_error_category = "connection_error"
                elif isinstance(err, requests.exceptions.HTTPError) and err.response is not None:
                    self.last_error_category = classify_endpoint_http_error(
                        "/chat/completions", int(err.response.status_code)
                    )["category"]
                else:
                    self.last_error_category = "stream_or_parse_error"
                if allow_local_recovery_probes:
                    eng_state, eng_detail = self.probe_engine_state()
                else:
                    eng_state, eng_detail = ENGINE_REQUEST_FAILED, None
                if eng_state == ENGINE_TERMINATED:
                    self.events.emit(
                        EventType.ERROR,
                        f"[ADAPTER FATAL] Engine state={ENGINE_TERMINATED}: {eng_detail}",
                        level="error",
                    )
                    raise EngineTerminatedError(f"Inference engine terminated ({ENGINE_TERMINATED}): {eng_detail}") from err
                self.events.emit(
                    EventType.LOG,
                    f"[ADAPTER WARNING] Request failed after {elapsed:.1f}s "
                    f"(Attempt {attempt}/{self.config.max_api_retries}, engine_state={eng_state}): {safe_err}",
                    level="warning",
                )
                if attempt < self.config.max_api_retries:
                    if stop_event and stop_event.is_set():
                        break
                    self.events.emit(
                        EventType.LOG,
                        f"[ADAPTER RETRY] Backing off {self.config.retry_backoff_s}s before retry...",
                        level="warning",
                    )
                    deadline = time.time() + self.config.retry_backoff_s
                    while time.time() < deadline:
                        if stop_event and stop_event.is_set():
                            return ChatCompletionResult(
                                message={"role": "assistant", "content": ""},
                                finish_reason="stopped",
                                retries_used=retries_used,
                                was_stopped=True,
                            )
                        time.sleep(0.25)
                    if (
                        allow_local_recovery_probes
                        and self.capabilities.get_capability("models_endpoint") != CAPABILITY_UNSUPPORTED
                    ):
                        self.wait_until_alive(max_checks=15, interval_s=5.0, stop_event=stop_event)

        safe_final = _sanitize_error(last_err, self.config.api_key) if last_err else "Unknown error"
        raise RuntimeError(
            f"Model request failed after {self.config.max_api_retries} attempts: {safe_final}"
        )

    def diagnose_endpoint(self, *, run_live_probe: bool = False) -> EndpointDiagnosticResult:
        '''
        Read-only endpoint diagnostic distinguishing detected, verified, unknown, and not_tested states.
        Never mutates workspace files or configuration. Live `/chat/completions` probe runs ONLY
        when `run_live_probe=True` is explicitly requested by the caller.
        '''
        inspection = self.inspect_server()
        meta = inspection.server_metadata or {}
        models_status = str(meta.get("models_endpoint_status") or "error")
        selected_model = (self.config.model_name or "").strip()
        warnings: List[str] = []
        errors: List[str] = []
        if models_status == "auth_rejected":
            auth_status = "rejected"
            errors.append(inspection.error or "Authentication rejected by endpoint (HTTP 401/403).")
        elif inspection.reachable and models_status == "available":
            auth_status = "ok"
        else:
            auth_status = "unknown"
        if not selected_model:
            selected_status = "not_specified"
        elif models_status == "available":
            selected_status = "found" if selected_model in inspection.active_model_ids else "not_found"
            if selected_status == "not_found":
                warnings.append(f"Configured model '{selected_model}' not present in /models response.")
        else:
            selected_status = "unknown"
            if models_status == "unsupported":
                warnings.append(
                    "/models endpoint is unsupported (404/405/501); selected model presence is unknown."
                )
        if not inspection.reachable and inspection.error:
            errors.append(inspection.error)
        chat_status = "not_tested"
        streaming_status = "not_tested"
        native_tools_status = "not_tested"
        if run_live_probe and inspection.reachable and auth_status != "rejected":
            probe_model = selected_model or (inspection.active_model_ids[0] if inspection.active_model_ids else "")
            if not probe_model:
                chat_status = "error"
                errors.append("Cannot run live probe without a selected or discovered model ID.")
            else:
                orig_model = self.config.model_name
                try:
                    self.config.model_name = probe_model
                    self.chat_completion(
                        messages=[{"role": "user", "content": "Reply with OK."}],
                        max_tokens=16,
                        tools_schema=None,
                        stream=True,
                        allow_thought_watchdog=False,
                    )
                    chat_status = "verified"
                    if self.capabilities.get_capability("streaming") == CAPABILITY_SUPPORTED and (
                        self.capabilities.get_capability_method("streaming") == CAPABILITY_METHOD_VERIFIED
                    ):
                        streaming_status = "verified"
                    else:
                        streaming_status = "unavailable"
                    auth_status = "ok"
                except NonRetryableAPIError as err:
                    msg = redact_secrets(str(err), self.config.api_key)
                    if "auth_rejected" in msg or "permission_denied" in msg:
                        auth_status = "rejected"
                    chat_status = "rejected"
                    errors.append(msg)
                except Exception as err:
                    chat_status = "error"
                    errors.append(redact_secrets(str(err), self.config.api_key))
                finally:
                    self.config.model_name = orig_model
        return EndpointDiagnosticResult(
            sanitized_endpoint=sanitize_url(self.config.api_base_url),
            provider_category=classify_provider_category(self.config.api_base_url, inspection.capabilities.provider),
            detected_provider=inspection.capabilities.provider,
            selected_model=selected_model,
            reachable=inspection.reachable,
            auth_status=auth_status,
            models_endpoint_status=models_status,
            selected_model_status=selected_status,
            chat_completions_status=chat_status,
            streaming_status=streaming_status,
            native_tools_status=native_tools_status,
            live_probe_executed=bool(run_live_probe and inspection.reachable and auth_status != "rejected"),
            capabilities=dict(self.capabilities.capabilities),
            capability_methods=dict(self.capabilities.capability_methods),
            warnings=warnings,
            errors=errors,
        )
    def unload_model(self, model_name: Optional[str] = None) -> Tuple[bool, str]:
        target_model = model_name or self.config.model_name
        if not should_probe_strata_endpoints(
            self.config.api_base_url,
            route_api_via_proxy=bool(getattr(self.config, "route_api_via_proxy", False)),
        ):
            return (
                False,
                f"Automatic model unload is not applicable to remote API endpoint {sanitize_url(self.config.api_base_url)}.",
            )
        endpoints = [
            (f"{self.config.api_base_url}/models/unload", {"model": target_model}),
            (f"{self.config.server_url}/models/unload", {"model": target_model}),
            (f"{self.config.server_url}/unload", {"model": target_model}),
        ]

        attempts_log: List[str] = []
        for url, body in endpoints:
            try:
                resp = requests.post(
                    url,
                    headers=self._headers,
                    proxies=self._proxies,
                    json=body,
                    timeout=15,
                )
                if 200 <= resp.status_code < 300:
                    return True, f"Model '{target_model}' unloaded via {url} (HTTP {resp.status_code})."
                attempts_log.append(f"{url} -> HTTP {resp.status_code}")
            except Exception as err:
                attempts_log.append(f"{url} -> {_sanitize_error(err, self.config.api_key)}")

        strata_bin = _resolve_cli_binary("strata")
        if strata_bin:
            for cmd in (
                [strata_bin, "models", "unload", target_model],
                [strata_bin, "unload", target_model],
            ):
                try:
                    proc = subprocess.run(
                        cmd,
                        shell=False,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=20,
                        encoding="utf-8",
                        errors="replace",
                    )
                    if proc.returncode == 0:
                        return True, f"Model '{target_model}' unloaded via Strata CLI: {proc.stdout.strip()}"
                    attempts_log.append(f"CLI {' '.join(cmd[1:])} -> exit {proc.returncode}")
                except Exception as err:
                    attempts_log.append(f"CLI error -> {_sanitize_error(err, self.config.api_key)}")

        detail = "; ".join(attempts_log) if attempts_log else "No unload mechanism available."
        return (
            False,
            f"Could not verify automatic unload for '{target_model}'. "
            f"Please unload manually in your server UI/CLI. Details: {detail}",
        )