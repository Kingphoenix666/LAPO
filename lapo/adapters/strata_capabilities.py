"""Single Source of Truth (SSOT) for Strata/HotRod capability detection, Qwen4 readiness,
defensive JSON metrics normalization, and read-only `strata scan` parsing.
"""
from __future__ import annotations
from datetime import datetime
import json
import math
import re
from typing import Any, Dict, List, Optional, Tuple
from lapo.models import (
    CAPABILITY_METHOD_DETECTED,
    CAPABILITY_METHOD_NOT_TESTED,
    CAPABILITY_METHOD_PROVIDER_DECLARED,
    CAPABILITY_SUPPORTED,
    CAPABILITY_UNKNOWN,
    CAPABILITY_UNSUPPORTED,
    CLI_AVAILABLE,
    CLI_UNAVAILABLE,
    RuntimeCapabilities,
    utc_now_iso,
)
# Forbidden keys that must NEVER be copied into normalized telemetry/reports (HR-05 privacy)
_REDACTED_CONTENT_KEYS = frozenset({
    "prompt",
    "prompts",
    "input",
    "messages",
    "response",
    "output",
    "content",
    "reasoning",
    "reasoning_content",
    "completion",
    "headers",
    "authorization",
    "api_key",
    "cookie",
    "cookies",
    "request_body",
    "response_body",
})
def _as_bool_or_none(val: Any) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "yes", "1", "supported", "enabled", "available"):
            return True
        if low in ("false", "no", "0", "unsupported", "disabled", "unavailable", "none", "off"):
            return False
    return None
def _as_float_or_none(val: Any) -> Optional[float]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    return None
def _as_int_or_none(val: Any) -> Optional[int]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float) and val.is_integer():
        return int(val)
    return None
MIN_VERIFIED_STRATA_QWEN4_ENGINE_VERSION: Tuple[int, ...] = (0, 1, 77)
def _parse_semver_tuple(raw: Optional[str]) -> Optional[Tuple[int, ...]]:
    """Extract numeric version tuple like '0.1.77' or '0.1.77-windows-x86_64' -> (0, 1, 77)."""
    if not raw or not isinstance(raw, str):
        return None
    m = re.search(r"(\d+(?:\.\d+){1,3})", raw.strip())
    if not m:
        return None
    try:
        return tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return None
def _is_verified_strata_qwen4_reasoning_runtime(
    *,
    provider: str,
    engine_family: str,
    engine_version: Optional[str],
    model_obj: Optional[Dict[str, Any]],
) -> bool:
    """
    Narrow, versioned compatibility predicate for Strata Qwen4 `q4_lite` runtimes.
    Requires verified Strata provider, exact active-model object from /v1/models,
    authoritative `qwen4` engine family, and engine version >= 0.1.77.
    """
    if provider not in ("strata", "strata_hotrod"):
        return False
    if engine_family != "qwen4":
        return False
    if not isinstance(model_obj, dict):
        return False
    ver_tuple = _parse_semver_tuple(engine_version)
    if ver_tuple is None:
        return False
    return ver_tuple >= MIN_VERIFIED_STRATA_QWEN4_ENGINE_VERSION
def _as_str_or_none(val: Any) -> Optional[str]:
    if val is None or isinstance(val, (bool, dict, list)):
        return None
    s = str(val).strip()
    return s or None
def _detect_provider(
    props: Optional[Dict[str, Any]],
    status: Optional[Dict[str, Any]],
    model_obj: Optional[Dict[str, Any]],
    metrics: Optional[Dict[str, Any]],
    cli_available: bool,
) -> str:
    sources = [props, status, model_obj, metrics]
    for src in sources:
        if not isinstance(src, dict):
            continue
        blob = " ".join(
            str(src.get(k) or "")
            for k in ("provider", "server", "engine", "engine_name", "engine_build", "fork", "service", "owned_by")
        ).lower()
        if "hotrod" in blob or "looper" in blob:
            return "strata_hotrod"
        if "strata" in blob:
            return "strata"
        if "ollama" in blob:
            return "ollama"
        if "lmstudio" in blob or "lm-studio" in blob or "organization_owner" in blob:
            return "lm_studio"
        if "vllm" in blob:
            return "vllm"
        if "llama.cpp" in blob or "llama-server" in blob:
            return "llama_cpp"
        eng = src.get("engine")
        if isinstance(eng, dict):
            eng_blob = " ".join(str(eng.get(k) or "") for k in ("name", "family", "build", "fork")).lower()
            if "hotrod" in eng_blob or "looper" in eng_blob:
                return "strata_hotrod"
            if "strata" in eng_blob:
                return "strata"
    if isinstance(metrics, dict) and any(k in metrics for k in ("conversation_cache", "residency", "timeline")):
        return "strata_hotrod" if ("residency" in metrics or "timeline" in metrics) else "strata"
    if isinstance(status, dict) and any(k in status for k in ("engine", "cache_max_tokens")):
        return "strata"
    # Never classify a generic llama.cpp/LM Studio `/props` server as Strata solely because `strata` CLI is in PATH.
    if cli_available and isinstance(status, dict):
        return "strata"
    return "openai_compatible" if (props or status or model_obj) else "unknown"
def _detect_engine_family(
    props: Optional[Dict[str, Any]],
    status: Optional[Dict[str, Any]],
    model_obj: Optional[Dict[str, Any]],
    metrics: Optional[Dict[str, Any]],
    local_model_config: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Optional[str]]:
    """
    Detect engine family ONLY from authoritative metadata fields (never from arbitrary display names alone).
    Returns `(family, source)`.
    """
    candidates: List[Tuple[str, Any]] = []
    if isinstance(status, dict):
        for k in ("engine_family", "engine_name", "engine_path", "engine_kind", "family", "engine"):
            if status.get(k) is not None:
                candidates.append((f"/status.{k}", status.get(k)))
    if isinstance(props, dict):
        for k in ("engine_family", "engine_name", "engine_kind", "family", "dialect"):
            if props.get(k) is not None:
                candidates.append((f"/props.{k}", props.get(k)))
    if isinstance(model_obj, dict):
        for k in ("engine_family", "engine_name", "engine", "engine_path", "family", "model_family", "architecture", "dialect"):
            if model_obj.get(k) is not None:
                candidates.append((f"/v1/models.{k}", model_obj.get(k)))
        model_meta = model_obj.get("meta") if isinstance(model_obj.get("meta"), dict) else model_obj.get("metadata")
        if isinstance(model_meta, dict):
            for k in ("engine_family", "engine_name", "engine", "engine_path", "family", "model_family", "architecture", "dialect"):
                if model_meta.get(k) is not None:
                    candidates.append((f"/v1/models.meta.{k}", model_meta.get(k)))
    if isinstance(metrics, dict) and isinstance(metrics.get("engine"), dict):
        eng = metrics["engine"]
        for k in ("family", "engine_family", "name", "engine", "dialect"):
            if eng.get(k) is not None:
                candidates.append((f"/metrics.engine.{k}", eng.get(k)))
    if isinstance(local_model_config, dict):
        for k in ("engine_family", "arch", "exe"):
            if local_model_config.get(k) is not None:
                candidates.append((f"strata_model_config.{k}", local_model_config.get(k)))
    for src_label, raw_val in candidates:
        if isinstance(raw_val, dict):
            val = " ".join(str(v) for v in raw_val.values() if v is not None).lower()
        else:
            val = str(raw_val).strip().lower()
        if not val:
            continue
        if "hotrod" in val and "deepseek" in val:
            return "hotrod_deepseek", src_label
        if "hotrod" in val and "qwen" in val:
            return "hotrod_qwen", src_label
        if "strata-q4" in val or "q4-lite" in val or "q4_lite" in val or "qwen4" in val or "qwen-4" in val:
            return "qwen4", src_label
        if "deepseek" in val and ("hotrod" in src_label or "looper" in val):
            return "hotrod_deepseek", src_label
        if "inkling" in val:
            return "inkling", src_label
        if re.search(r"\bling\b", val):
            return "ling", src_label
        if "hy4" in val or "hunyuan" in val:
            return "hy4", src_label
        if "qwen" in val:
            return "qwen", src_label
    return "unknown", None
def _detect_model_source(
    props: Optional[Dict[str, Any]],
    status: Optional[Dict[str, Any]],
    model_obj: Optional[Dict[str, Any]],
    metrics: Optional[Dict[str, Any]],
    local_model_config: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Optional[str]]:
    """Detect `.strata` pack vs `gguf` vs `custom` strictly from authoritative metadata."""
    containers: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(model_obj, dict):
        containers.append(("/v1/models", model_obj))
    if isinstance(props, dict):
        containers.append(("/props", props))
    if isinstance(status, dict):
        containers.append(("/status", status))
    if isinstance(metrics, dict) and isinstance(metrics.get("engine"), dict):
        containers.append(("/metrics.engine", metrics["engine"]))
    if isinstance(local_model_config, dict):
        containers.append(("strata_model_config", local_model_config))
    for src_label, obj in containers:
        for k in ("model_source", "source_type", "build_type", "format", "model_format", "pack_type", "file", "model_path"):
            raw = obj.get(k)
            if not raw or not isinstance(raw, str):
                continue
            low = raw.strip().lower()
            if "strata_pack" in low or low.endswith(".strata") or ".strata" in low or low == "strata":
                return "strata_pack", f"{src_label}.{k}"
            if "gguf" in low or "unsloth" in low:
                return "gguf", f"{src_label}.{k}"
            if low == "custom":
                return "custom", f"{src_label}.{k}"
        if obj.get("custom") is True or obj.get("is_custom") is True:
            return "custom", f"{src_label}.custom"
    return "unknown", None
def _detect_backend(
    props: Optional[Dict[str, Any]],
    status: Optional[Dict[str, Any]],
    model_obj: Optional[Dict[str, Any]],
    metrics: Optional[Dict[str, Any]],
    local_model_config: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Optional[str]]:
    containers: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(status, dict):
        containers.append(("/status", status))
    if isinstance(props, dict):
        containers.append(("/props", props))
    if isinstance(model_obj, dict):
        containers.append(("/v1/models", model_obj))
    if isinstance(metrics, dict) and isinstance(metrics.get("engine"), dict):
        containers.append(("/metrics.engine", metrics["engine"]))
    if isinstance(metrics, dict) and isinstance(metrics.get("hardware_static"), dict):
        containers.append(("/metrics.hardware_static", metrics["hardware_static"]))
    if isinstance(local_model_config, dict):
        containers.append(("strata_model_config", local_model_config))
    for src_label, obj in containers:
        for k in ("backend", "compute_backend", "gpu_backend", "accelerator", "device_backend"):
            raw = obj.get(k)
            if not raw or not isinstance(raw, str):
                continue
            low = raw.strip().lower()
            for known in ("cuda", "hip", "rocm", "metal", "sycl"):
                if known in low:
                    norm = "hip" if known == "rocm" else known
                    return norm, f"{src_label}.{k}"
    return "unknown", None
def _extract_explicit_cap_flag(
    obj: Optional[Dict[str, Any]],
    names: Tuple[str, ...],
    param_names: Tuple[str, ...] = (),
) -> Optional[bool]:
    """Check explicit capability maps, boolean fields, and supported_parameters lists."""
    if not isinstance(obj, dict):
        return None
    caps = obj.get("capabilities")
    if isinstance(caps, dict):
        for n in names:
            if n in caps:
                parsed = _as_bool_or_none(caps[n])
                if parsed is not None:
                    return parsed
    features = obj.get("features")
    if isinstance(features, dict):
        for n in names:
            if n in features:
                parsed = _as_bool_or_none(features[n])
                if parsed is not None:
                    return parsed
    elif isinstance(features, list):
        fset = {str(x).strip().lower() for x in features}
        for n in names:
            if n.lower() in fset:
                return True
    for n in names:
        for key in (n, f"supports_{n}", f"{n}_supported"):
            if key in obj:
                parsed = _as_bool_or_none(obj[key])
                if parsed is not None:
                    return parsed
    if param_names:
        for list_key in ("supported_parameters", "supported_request_fields", "request_parameters"):
            plist = obj.get(list_key)
            if isinstance(plist, list):
                pset = {str(x).strip().lower() for x in plist}
                if any(p.lower() in pset for p in param_names):
                    return True
                # Only treat explicit non-empty supported_parameters list as negative if it's authoritative
                if pset:
                    return False
    return None
CONFIRMED_UNSUPPORTED_METRICS_REASONS = (
    "http_404_unsupported",
    "http_405_unsupported",
    "http_501_unsupported",
)
def is_confirmed_metrics_unsupported(diag: Optional[Dict[str, Any]]) -> bool:
    """True only when `/metrics` returned an authoritative non-HTML 404/405/501 rejection."""
    if not isinstance(diag, dict):
        return False
    return str(diag.get("reason") or "").strip().lower() in CONFIRMED_UNSUPPORTED_METRICS_REASONS
def inspect_runtime_capabilities(
    *,
    model_id: str,
    api_ok: bool,
    model_obj: Optional[Dict[str, Any]],
    props: Optional[Dict[str, Any]],
    model_props: Optional[Dict[str, Any]],
    status: Optional[Dict[str, Any]],
    metrics: Optional[Dict[str, Any]],
    metrics_checked: bool,
    vision_capability: str,
    vision_source: Optional[str],
    cli_available: bool,
    installed_model_obj: Optional[Dict[str, Any]] = None,
    engine_version: Optional[str] = None,
    local_model_config: Optional[Dict[str, Any]] = None,
    metrics_fetch_diagnostic: Optional[Dict[str, Any]] = None,
    models_endpoint_status: Optional[str] = None,
) -> Tuple[RuntimeCapabilities, bool, Optional[str]]:
    """
    Build normalized tri-state `RuntimeCapabilities`, plus `(api_ready, api_unavailable_reason)`.
    Strict rules:
    - Never infer Vision/Loop/Drafting/Reasoning from model display name alone.
    - Never treat first `/v1/models` entry as metadata for a different configured model.
    - Never duplicate Strata's upstream `LOOP_READY` matrix.
    """
    provider = _detect_provider(props, status, model_obj, metrics, cli_available)
    if provider == "unknown" and api_ok:
        provider = "openai_compatible"
    merged_props = model_props if isinstance(model_props, dict) else props
    safe_local_cfg = local_model_config if (provider in ("strata", "strata_hotrod") and isinstance(model_obj, dict)) else None
    engine_family, fam_src = _detect_engine_family(merged_props, status, model_obj, metrics, safe_local_cfg)
    model_source, src_src = _detect_model_source(merged_props, status, model_obj, metrics, safe_local_cfg)
    backend, back_src = _detect_backend(merged_props, status, model_obj, metrics, safe_local_cfg)
    rc = RuntimeCapabilities(
        provider=provider,
        model_id=model_id,
        engine_family=engine_family,
        model_source=model_source,
        backend=backend,
    )
    if fam_src:
        rc.capability_sources["engine_family"] = fam_src
    if src_src:
        rc.capability_sources["model_source"] = src_src
    if back_src:
        rc.capability_sources["backend"] = back_src
    # 1) CLI availability
    rc.set_capability(
        "model_scan_cli",
        CLI_AVAILABLE if cli_available else CLI_UNAVAILABLE,
        "local_cli_path",
    )
    # 2) Vision (strictly mirrored from exact-model Vision inspection)
    if vision_capability == "available":
        rc.set_capability("vision", CAPABILITY_SUPPORTED, vision_source or "vision_inspection")
    elif vision_capability == "unavailable":
        rc.set_capability("vision", CAPABILITY_UNSUPPORTED, vision_source or "vision_inspection")
    else:
        rc.set_capability("vision", CAPABILITY_UNKNOWN, vision_source)
    # 3) Chat Completions & OpenAI API serving readiness (STR-03)
    explicit_api_ready: Optional[bool] = None
    api_ready_src: Optional[str] = None
    for src_label, obj in (
        ("/status", status),
        ("/props", merged_props),
        ("/v1/models", model_obj),
    ):
        flag = _extract_explicit_cap_flag(
            obj,
            ("chat_completions", "openai_api", "api_serving", "serving_api", "api_ready"),
        )
        if flag is not None:
            explicit_api_ready = flag
            api_ready_src = src_label
            break
    api_unavailable_reason: Optional[str] = None
    if explicit_api_ready is False:
        api_ready = False
        rc.set_capability(
            "chat_completions",
            CAPABILITY_UNSUPPORTED,
            api_ready_src,
            method=CAPABILITY_METHOD_PROVIDER_DECLARED,
        )
        api_unavailable_reason = (
            f"API endpoint unavailable / not exposed by active engine ({api_ready_src})"
        )
    elif api_ok:
        api_ready = True
        rc.set_capability(
            "models_endpoint",
            CAPABILITY_SUPPORTED,
            "/v1/models",
            method=CAPABILITY_METHOD_DETECTED,
        )
        rc.set_capability(
            "chat_completions",
            CAPABILITY_SUPPORTED,
            "/v1/models",
            method=CAPABILITY_METHOD_DETECTED,
        )
    elif models_endpoint_status == "unsupported":
        # A 404/405/501 from /models does NOT prove /chat/completions is unavailable.
        api_ready = True
        rc.set_capability(
            "models_endpoint",
            CAPABILITY_UNSUPPORTED,
            "/v1/models",
            method=CAPABILITY_METHOD_DETECTED,
        )
        rc.set_capability(
            "chat_completions",
            CAPABILITY_UNKNOWN,
            None,
            method=CAPABILITY_METHOD_NOT_TESTED,
        )
    elif models_endpoint_status == "auth_rejected":
        api_ready = False
        rc.set_capability(
            "models_endpoint",
            CAPABILITY_UNKNOWN,
            "/v1/models",
            method=CAPABILITY_METHOD_DETECTED,
        )
        rc.set_capability(
            "chat_completions",
            CAPABILITY_UNKNOWN,
            None,
            method=CAPABILITY_METHOD_NOT_TESTED,
        )
        api_unavailable_reason = "Authentication rejected by endpoint (HTTP 401/403). Verify API key."
    else:
        api_ready = False
        if status is not None or installed_model_obj is not None:
            rc.set_capability(
                "chat_completions",
                CAPABILITY_UNSUPPORTED,
                "/v1/models",
                method=CAPABILITY_METHOD_DETECTED,
            )
            api_unavailable_reason = (
                "API endpoint unavailable / not exposed: model/runtime detected, but "
                "/v1/models did not expose an OpenAI-compatible serving endpoint"
            )
        else:
            rc.set_capability(
                "chat_completions",
                CAPABILITY_UNKNOWN,
                None,
                method=CAPABILITY_METHOD_NOT_TESTED,
            )
    # Ordered authoritative sources for capability flags (exact selected model first)
    cap_sources: List[Tuple[str, Optional[Dict[str, Any]]]] = [
        ("/v1/models", model_obj),
        ("/props?model" if model_props is not None else "/props", merged_props),
        ("/props", props if props is not merged_props else None),
        ("/status", status),
    ]
    # 4) Tool calls
    for src_label, obj in cap_sources:
        flag = _extract_explicit_cap_flag(obj, ("tool_calls", "tools", "function_calling"))
        if flag is not None:
            rc.set_capability(
                "tool_calls",
                CAPABILITY_SUPPORTED if flag else CAPABILITY_UNSUPPORTED,
                src_label,
            )
            break
    # 5) Reasoning effort & reasoning budget tokens (STR-04)
    for src_label, obj in cap_sources:
        flag = _extract_explicit_cap_flag(
            obj,
            ("reasoning_effort",),
            param_names=("reasoning_effort",),
        )
        if flag is not None:
            rc.set_capability(
                "reasoning_effort",
                CAPABILITY_SUPPORTED if flag else CAPABILITY_UNSUPPORTED,
                src_label,
            )
            break
    if rc.get_capability("reasoning_effort") == CAPABILITY_UNKNOWN and _is_verified_strata_qwen4_reasoning_runtime(
        provider=provider,
        engine_family=engine_family,
        engine_version=engine_version,
        model_obj=model_obj,
    ):
        rc.set_capability(
            "reasoning_effort",
            CAPABILITY_SUPPORTED,
            f"strata_qwen4_compat(q4_lite={engine_version})",
        )
    for src_label, obj in cap_sources:
        flag = _extract_explicit_cap_flag(
            obj,
            ("reasoning_budget", "reasoning_budget_tokens"),
            param_names=("reasoning_budget_tokens", "reasoning_budget"),
        )
        if flag is not None:
            rc.set_capability(
                "reasoning_budget",
                CAPABILITY_SUPPORTED if flag else CAPABILITY_UNSUPPORTED,
                src_label,
            )
            break
    # 6) Drafting, Loop, Loop-per-request, Batch (STR-03 & HR-04: observe only, never guess)
    for cap_key, names in (
        ("drafting", ("drafting", "mtp", "mtp_drafting", "speculative_decoding")),
        ("loop", ("loop", "loop_adapter", "two_step_loop")),
        ("loop_per_request", ("loop_per_request", "loop_passes")),
        ("batch", ("batch", "batching", "parallel_slots")),
    ):
        for src_label, obj in cap_sources:
            flag = _extract_explicit_cap_flag(obj, names)
            if flag is not None:
                rc.set_capability(
                    cap_key,
                    CAPABILITY_SUPPORTED if flag else CAPABILITY_UNSUPPORTED,
                    src_label,
                )
                break
    # Runtime observations from /metrics (only positive runtime evidence, never guesses).
    if isinstance(metrics, dict):
        is_prometheus = str(metrics.get("_format") or "").lower() == "prometheus"
        metrics_endpoint = "/metrics"
        if isinstance(metrics_fetch_diagnostic, dict):
            raw_ep = str(metrics_fetch_diagnostic.get("endpoint") or "").strip()
            if raw_ep.startswith("/"):
                metrics_endpoint = raw_ep.split("?", 1)[0]
        if is_prometheus:
            rc.set_capability("metrics_prometheus", CAPABILITY_SUPPORTED, metrics_endpoint)
            runtime_metrics = normalize_strata_metrics(metrics)
        else:
            rc.set_capability("metrics_json", CAPABILITY_SUPPORTED, metrics_endpoint)
            runtime_metrics = metrics
        eng = runtime_metrics.get("engine") if isinstance(runtime_metrics.get("engine"), dict) else {}
        if rc.get_capability("drafting") == CAPABILITY_UNKNOWN:
            raw_draft = eng.get("drafting") or eng.get("drafter")
            if isinstance(raw_draft, str) and raw_draft.strip():
                low_d = raw_draft.strip().lower()
                if low_d in ("mtp", "dflash2", "auto", "on", "enabled"):
                    rc.set_capability("drafting", CAPABILITY_SUPPORTED, "/metrics.engine")
                elif low_d in ("off", "none", "disabled", "false"):
                    rc.set_capability("drafting", CAPABILITY_UNSUPPORTED, "/metrics.engine")
        if rc.get_capability("loop") == CAPABILITY_UNKNOWN:
            raw_loop = eng.get("loop") if "loop" in eng else eng.get("loop_enabled")
            b_loop = _as_bool_or_none(raw_loop)
            if b_loop is not None:
                rc.set_capability(
                    "loop",
                    CAPABILITY_SUPPORTED if b_loop else CAPABILITY_UNSUPPORTED,
                    "/metrics.engine",
                )
        if rc.get_capability("batch") == CAPABILITY_UNKNOWN:
            live = runtime_metrics.get("live") if isinstance(runtime_metrics.get("live"), dict) else {}
            slots = live.get("slots")
            if isinstance(slots, list) and len(slots) > 1:
                rc.set_capability("batch", CAPABILITY_SUPPORTED, "/metrics.live.slots")
    elif metrics_checked:
        if is_confirmed_metrics_unsupported(metrics_fetch_diagnostic):
            rc.set_capability("metrics_json", CAPABILITY_UNSUPPORTED, "/metrics")
    # Compact observed runtime state summary (not raw secrets).
    obs: Dict[str, Any] = {}
    if isinstance(metrics, dict):
        runtime_metrics = (
            normalize_strata_metrics(metrics)
            if str(metrics.get("_format") or "").lower() == "prometheus"
            else metrics
        )
        eng = runtime_metrics.get("engine") if isinstance(runtime_metrics.get("engine"), dict) else {}
        for k in ("drafting", "drafter", "loop", "loop_enabled", "loop_passes", "kv_type", "max_context"):
            if k in eng and eng[k] is not None:
                obs[k] = eng[k]
    if obs:
        rc.raw_metadata["observed_engine"] = obs
    return rc, api_ready, api_unavailable_reason
# ----------------------------------------------------------------------
# HR-01: Backward-compatible Strata / HotRod `/metrics` JSON normalizer
# ----------------------------------------------------------------------
def _strip_private_keys(obj: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in obj.items():
        lk = str(k).strip().lower()
        if lk in _REDACTED_CONTENT_KEYS or "secret" in lk or "token_text" in lk:
            continue
        if isinstance(v, (int, float, bool)) or v is None:
            out[k] = v
        elif isinstance(v, str) and len(v) <= 128:
            out[k] = v
    return out
def _extract_request_timestamp(entry: Dict[str, Any]) -> Optional[float]:
    for key in ("time", "timestamp", "ts", "finished_at", "created_at", "started_at"):
        val = entry.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, (int, float)) and math.isfinite(float(val)):
            return float(val)
        if isinstance(val, str):
            s = val.strip()
            if not s:
                continue
            try:
                num = float(s)
                if math.isfinite(num):
                    return num
            except ValueError:
                pass
            try:
                iso = s[:-1] + "+00:00" if s.endswith("Z") else s
                return datetime.fromisoformat(iso).timestamp()
            except ValueError:
                continue
    return None


def _select_latest_request_entry(
    raw_reqs: List[Any],
    *,
    request_order: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Select the newest request entry from `/metrics.requests`.
    - When entries carry comparable timestamps (`time`/`timestamp`/`ts`/`created_at`/etc.),
      select the entry with the maximum (newest) timestamp regardless of list direction.
    - Otherwise honor `request_order` ('newest_first' or 'oldest_first'), defaulting to
      'newest_first' (index 0) to match official Strata (0.2.36+) and Strata-HotRod (`hist[::-1]`).
    """
    dict_reqs = [item for item in raw_reqs if isinstance(item, dict)]
    if not dict_reqs:
        return None
    if len(dict_reqs) == 1:
        return dict_reqs[0]

    timed: List[Tuple[float, int, Dict[str, Any]]] = []
    for idx, entry in enumerate(dict_reqs):
        ts = _extract_request_timestamp(entry)
        if ts is not None:
            timed.append((ts, idx, entry))
    if len(timed) >= 2:
        ts_values = [item[0] for item in timed]
        if max(ts_values) > min(ts_values):
            if (request_order or "newest_first").strip().lower() == "oldest_first":
                return max(timed, key=lambda item: (item[0], item[1]))[2]
            return max(timed, key=lambda item: (item[0], -item[1]))[2]

    order = (request_order or "newest_first").strip().lower()
    if order == "oldest_first":
        return dict_reqs[-1]
    return dict_reqs[0]


def normalize_strata_metrics(
    raw: Any,
    *,
    captured_at: Optional[str] = None,
    request_order: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Defensively normalize official Strata and Strata-HotRod (`looper.v2` and older) `/metrics` JSON.
    Rules:
    - Non-dict / unparsed text inputs return None safely; bounded Prometheus dictionaries are normalized.
    - Absent fields remain None / omitted, NEVER fabricated as 0.
    - Never persists full `timeline` arrays, full `residency` maps, or any request prompt/output/headers.
    """
    if not isinstance(raw, dict):
        return None
    ts = captured_at or utc_now_iso()
    missing_groups: List[str] = []
    # 1) engine
    engine_out: Dict[str, Any] = {}
    raw_eng = raw.get("engine")
    if isinstance(raw_eng, dict):
        if isinstance(raw_eng, dict):
            if "engine_family" not in engine_out:
                ef = _as_str_or_none(raw_eng.get("engine_family")) or _as_str_or_none(raw_eng.get("family"))
                if ef:
                    engine_out["engine_family"] = ef
            if "engine_version" not in engine_out:
                ev = _as_str_or_none(raw_eng.get("engine_version")) or _as_str_or_none(raw_eng.get("version"))
                if ev:
                    engine_out["engine_version"] = ev
            if "engine_build" not in engine_out:
                eb = _as_str_or_none(raw_eng.get("engine_build")) or _as_str_or_none(raw_eng.get("build"))
                if eb:
                    engine_out["engine_build"] = eb
            if "max_context" not in engine_out:
                mc = _as_int_or_none(raw_eng.get("max_context")) or _as_int_or_none(raw_eng.get("n_ctx"))
                if mc is not None and mc > 0:
                    engine_out["max_context"] = mc
            for src_k, dst_k in (
                ("model", "model"),
                ("model_id", "model"),
                ("drafting", "drafting"),
                ("drafter", "drafting"),
                ("kv_type", "kv_type"),
                ("kv", "kv_type"),
                ("expert_slots", "expert_slots"),
                ("experts_total", "experts_total"),
                ("experts", "experts_total"),
                ("resident_experts", "resident_experts"),
                ("expert_cache_mib", "expert_cache_mib"),
                ("cache_mb", "expert_cache_mb"),
                ("loop", "loop"),
                ("loop_enabled", "loop_enabled"),
                ("loop_passes", "loop_passes"),
                ("batch_size", "batch_size"),
            ):
                if src_k in raw_eng and raw_eng[src_k] is not None and dst_k not in engine_out:
                    engine_out[dst_k] = raw_eng[src_k]
            for extra_k, extra_v in _strip_private_keys(raw_eng).items():
                if extra_k not in engine_out and extra_v is not None:
                    engine_out[extra_k] = extra_v
    else:
        missing_groups.append("engine")
    # 2) totals (supports both nested `totals` and flat legacy Strata `/metrics`)
    totals_out: Dict[str, Any] = {}
    raw_totals = raw.get("totals") if isinstance(raw.get("totals"), dict) else None
    totals_src = raw_totals if raw_totals is not None else raw
    total_fields = (
        ("since", "since", _as_str_or_none),
        ("requests", "requests", _as_int_or_none),
        ("prompt_tokens", "prompt_tokens", _as_int_or_none),
        ("prompt_tokens_reused", "prompt_tokens_reused", _as_int_or_none),
        ("reused_tokens", "prompt_tokens_reused", _as_int_or_none),
        ("reused", "prompt_tokens_reused", _as_int_or_none),
        ("output_tokens", "output_tokens", _as_int_or_none),
        ("completion_tokens", "output_tokens", _as_int_or_none),
        ("prompt_ms", "prompt_ms", _as_float_or_none),
        ("decode_ms", "decode_ms", _as_float_or_none),
        ("drafts_offered", "drafts_offered", _as_int_or_none),
        ("drafts_accepted", "drafts_accepted", _as_int_or_none),
        ("file_read_mb", "file_read_mb", _as_float_or_none),
        ("ssd_read_mb", "file_read_mb", _as_float_or_none),
        ("file_mb", "file_read_mb", _as_float_or_none),
        ("ram_blobs", "ram_blobs", _as_int_or_none),
        ("file_blobs", "file_blobs", _as_int_or_none),
        ("hit_rate", "hit_rate", _as_float_or_none),
        ("pcie_share", "pcie_share", _as_float_or_none),
    )
    for src_k, dst_k, conv in total_fields:
        if dst_k in totals_out:
            continue
        if src_k in totals_src and totals_src[src_k] is not None:
            parsed = conv(totals_src[src_k])
            if parsed is not None:
                totals_out[dst_k] = parsed
    # Keep legacy `since` as int/float timestamp too if numeric
    if "since" not in totals_out and "since" in totals_src and totals_src["since"] is not None:
        if not isinstance(totals_src["since"], (bool, dict, list)):
            totals_out["since"] = totals_src["since"]
    if not totals_out:
        missing_groups.append("totals")
    # 3) live & live.slots (parallel/batch observation only; supports official Strata 0.2.36 & HotRod)
    live_out: Dict[str, Any] = {}
    raw_live = raw.get("live")
    if isinstance(raw_live, dict):
        for src_k, dst_k in (("state", "state"), ("phase", "phase")):
            if src_k in raw_live and raw_live[src_k] is not None and dst_k not in live_out:
                sv = _as_str_or_none(raw_live[src_k])
                if sv is not None:
                    live_out[dst_k] = sv

        # Explicit alias layer preserving semantic distinctions (F-02):
        # - `tok_s` -> `decode_tok_s` (instantaneous); `tok_s_mean` -> `decode_tok_s_mean` (average)
        # - `prompt_read` -> `prompt_read_tokens`; `prompt_total` -> `prompt_total_tokens`
        # - Absent fields stay omitted; never fabricate zeroes.
        live_field_specs = (
            ("queued_requests", "queued_requests", _as_int_or_none),
            ("queued", "queued_requests", _as_int_or_none),
            ("prompt_progress", "prompt_progress", _as_float_or_none),
            ("prompt_tokens", "prompt_tokens", _as_int_or_none),
            ("prompt_read_tokens", "prompt_read_tokens", _as_int_or_none),
            ("prompt_read", "prompt_read_tokens", _as_int_or_none),
            ("prompt_total_tokens", "prompt_total_tokens", _as_int_or_none),
            ("prompt_total", "prompt_total_tokens", _as_int_or_none),
            ("reused_tokens", "reused_tokens", _as_int_or_none),
            ("reused", "reused_tokens", _as_int_or_none),
            ("generated_tokens", "generated_tokens", _as_int_or_none),
            ("generated", "generated_tokens", _as_int_or_none),
            ("max_tokens", "max_tokens", _as_int_or_none),
            ("elapsed_s", "elapsed_s", _as_float_or_none),
            ("decode_tok_s", "decode_tok_s", _as_float_or_none),
            ("tok_s", "decode_tok_s", _as_float_or_none),
            ("decode_tok_s_mean", "decode_tok_s_mean", _as_float_or_none),
            ("tok_s_mean", "decode_tok_s_mean", _as_float_or_none),
            ("prefill_tok_s", "prefill_tok_s", _as_float_or_none),
            ("prefill_tok_s_mean", "prefill_tok_s", _as_float_or_none),
            ("kv_cache_usage_pct", "kv_cache_usage_pct", _as_float_or_none),
            ("hit_rate", "hit_rate", _as_float_or_none),
            ("pcie_share", "pcie_share", _as_float_or_none),
            ("parallel", "parallel", _as_int_or_none),
            ("running", "running", _as_int_or_none),
            ("waiting", "waiting", _as_int_or_none),
            ("outside_slots", "outside_slots", _as_int_or_none),
            ("admitting", "admitting", _as_int_or_none),
        )
        for src_k, dst_k, conv in live_field_specs:
            if dst_k in live_out:
                continue
            if src_k in raw_live and raw_live[src_k] is not None:
                parsed = conv(raw_live[src_k])
                if parsed is not None:
                    live_out[dst_k] = parsed

        raw_slots = raw_live.get("slots")
        if isinstance(raw_slots, list):
            slot_summaries = []
            for s in raw_slots[:16]:
                if isinstance(s, dict):
                    slot_id = s.get("id") if "id" in s else s.get("slot")
                    gen_val = _as_int_or_none(
                        s.get("generated_tokens") if "generated_tokens" in s else s.get("generated")
                    )
                    slot_entry: Dict[str, Any] = {
                        "id": slot_id,
                        "state": _as_str_or_none(s.get("state")),
                        "prompt_tokens": _as_int_or_none(s.get("prompt_tokens")),
                        "generated_tokens": gen_val,
                        "tok_s": _as_float_or_none(s.get("tok_s") if "tok_s" in s else s.get("decode_tok_s")),
                    }
                    held = _as_int_or_none(s.get("held_tokens"))
                    if held is not None:
                        slot_entry["held_tokens"] = held
                    elapsed = _as_float_or_none(s.get("elapsed_s"))
                    if elapsed is not None:
                        slot_entry["elapsed_s"] = elapsed
                    slot_summaries.append(slot_entry)
            live_out["slots_count"] = len(raw_slots)
            live_out["active_slots"] = sum(
                1 for s in slot_summaries if (s.get("state") or "").lower() not in ("", "idle", "free")
            )
            live_out["slots"] = slot_summaries
    else:
        missing_groups.append("live")
    # 4) hardware & optional hardware_static
    hw_out: Dict[str, Any] = {}
    raw_hw = raw.get("hardware")
    raw_hws = raw.get("hardware_static")
    if isinstance(raw_hws, dict):
        for k in ("gpu_name", "cpu_name"):
            v = _as_str_or_none(raw_hws.get(k))
            if v is not None:
                hw_out[k] = v
    if isinstance(raw_hw, dict):
        hw_aliases = (
            ("gpu_util_pct", "gpu_util_pct"),
            ("gpu_util", "gpu_util_pct"),
            ("gpu_load_pct", "gpu_util_pct"),
            ("gpu_mem_used_bytes", "gpu_mem_used_bytes"),
            ("gpu_mem_used", "gpu_mem_used_bytes"),
            ("gpu_mem_total_bytes", "gpu_mem_total_bytes"),
            ("gpu_mem_total", "gpu_mem_total_bytes"),
            ("gpu_mem_used_mb", "gpu_mem_used_mb"),
            ("gpu_temp_c", "gpu_temp_c"),
            ("gpu_temp", "gpu_temp_c"),
            ("gpu_power_w", "gpu_power_w"),
            ("gpu_power", "gpu_power_w"),
            ("gpu_pcie_gen", "gpu_pcie_gen"),
            ("gpu_pcie_gen_max", "gpu_pcie_gen_max"),
            ("cpu_pct", "cpu_pct"),
            ("cpu", "cpu_pct"),
            ("ram_used_bytes", "ram_used_bytes"),
            ("ram_used", "ram_used_bytes"),
            ("ram_total_bytes", "ram_total_bytes"),
            ("ram_total", "ram_total_bytes"),
            ("ram_used_mb", "ram_used_mb"),
            ("disk_read_mb_s", "disk_read_mb_s"),
            ("disk_read_mb", "disk_read_mb"),
            ("disk_write_mb", "disk_write_mb"),
            ("file_read_mb", "file_read_mb"),
            ("pcie_rx_mb_s", "pcie_rx_mb_s"),
            ("pcie_tx_mb_s", "pcie_tx_mb_s"),
            ("pcie_share", "pcie_share"),
        )
        for src_k, dst_k in hw_aliases:
            if dst_k in hw_out:
                continue
            if src_k in raw_hw and raw_hw[src_k] is not None:
                val = _as_float_or_none(raw_hw[src_k])
                if val is not None:
                    hw_out[dst_k] = val
        gpus = raw_hw.get("gpus")
        if isinstance(gpus, list):
            hw_out["gpu_count"] = len(gpus)
            if gpus and isinstance(gpus[0], dict):
                g0 = gpus[0]
                if "gpu_util_pct" not in hw_out:
                    v = _as_float_or_none(g0.get("util_pct") if "util_pct" in g0 else g0.get("load_pct"))
                    if v is not None:
                        hw_out["gpu_util_pct"] = v
                if "gpu_mem_used_bytes" not in hw_out:
                    v = _as_float_or_none(g0.get("mem_used_bytes") if "mem_used_bytes" in g0 else g0.get("vram_used_bytes"))
                    if v is not None:
                        hw_out["gpu_mem_used_bytes"] = v
                if "gpu_mem_total_bytes" not in hw_out:
                    v = _as_float_or_none(g0.get("mem_total_bytes") if "mem_total_bytes" in g0 else g0.get("vram_total_bytes"))
                    if v is not None:
                        hw_out["gpu_mem_total_bytes"] = v
                if "gpu_temp_c" not in hw_out:
                    v = _as_float_or_none(g0.get("temp_c"))
                    if v is not None:
                        hw_out["gpu_temp_c"] = v
    if not isinstance(raw_hw, dict) and not isinstance(raw_hws, dict):
        missing_groups.append("hardware")
    # 5) conversation_cache
    cc_out: Dict[str, Any] = {}
    raw_cc = raw.get("conversation_cache")
    if isinstance(raw_cc, dict):
        for k in ("enabled", "budget", "budget_mib", "budget_tokens", "slots", "parks", "restores", "evictions", "reused_tokens"):
            if k in raw_cc and raw_cc[k] is not None:
                cc_out[k] = raw_cc[k]
    else:
        missing_groups.append("conversation_cache")
    # 6) request_summary (strictly numeric, non-content summaries only; HR-05 / F-01)
    req_out: Dict[str, Any] = {}
    raw_reqs = raw.get("requests")
    if isinstance(raw_reqs, list) and raw_reqs:
        latest = _select_latest_request_entry(raw_reqs, request_order=request_order)
        req_out["count"] = len(raw_reqs)
        if latest:
            safe_latest = _strip_private_keys(latest)
            for k in ("duration_ms", "hit_rate", "decode_tok_s", "prefill_tok_s", "prompt_tokens", "output_tokens", "status"):
                if k in safe_latest and safe_latest[k] is not None:
                    req_out[f"latest_{k}"] = safe_latest[k]
            # Official Strata 0.2.36+ reports `duration_s` and `finish`
            if "latest_duration_ms" not in req_out and "duration_s" in safe_latest:
                dur_s = _as_float_or_none(safe_latest.get("duration_s"))
                if dur_s is not None:
                    req_out["latest_duration_ms"] = round(dur_s * 1000.0, 3)
            if "latest_status" not in req_out and "finish" in safe_latest:
                fin = _as_str_or_none(safe_latest.get("finish"))
                if fin is not None:
                    req_out["latest_status"] = fin
    elif isinstance(raw_reqs, dict):
        safe_dict = _strip_private_keys(raw_reqs)
        for k in ("count", "latest_hit_rate", "hit_rate", "latest_decode_tok_s", "avg_decode_tok_s", "duration_ms"):
            if k in safe_dict:
                req_out[k] = safe_dict[k]
    else:
        missing_groups.append("requests")
    # 7) residency_summary (compact summary only; never persist full expert maps; HR-06)
    res_out: Dict[str, Any] = {}
    raw_res = raw.get("residency")
    if isinstance(raw_res, dict):
        rows = raw_res.get("rows") or raw_res.get("layers") or raw_res.get("experts")
        if isinstance(rows, list):
            res_out["row_count"] = len(rows)
        elif isinstance(rows, dict):
            res_out["row_count"] = len(rows)
        for k in ("age_ms", "updated_at", "hit_rate", "pcie_share", "resident_pct"):
            if k in raw_res and raw_res[k] is not None and not isinstance(raw_res[k], (dict, list)):
                res_out[k] = raw_res[k]
    elif isinstance(raw_res, list):
        res_out["row_count"] = len(raw_res)
    else:
        missing_groups.append("residency")
    # 8) timeline_summary (compact summary only; never persist full timeline arrays; HR-06)
    tl_out: Dict[str, Any] = {}
    raw_tl = raw.get("timeline")
    if isinstance(raw_tl, dict):
        windows = raw_tl.get("windows") or raw_tl.get("events") or raw_tl.get("layers")
        if isinstance(windows, list):
            tl_out["window_count"] = len(windows)
            wait_vals = [
                _as_float_or_none(w.get("read_wait_ms") if "read_wait_ms" in w else w.get("host_wait_ms"))
                for w in windows
                if isinstance(w, dict)
            ]
            valid_waits = [v for v in wait_vals if v is not None]
            if valid_waits:
                tl_out["total_read_wait_ms"] = round(sum(valid_waits), 3)
        for k in ("enabled", "total_read_wait_ms", "window_count"):
            if k in raw_tl and raw_tl[k] is not None and k not in tl_out and not isinstance(raw_tl[k], (dict, list)):
                tl_out[k] = raw_tl[k]
    elif isinstance(raw_tl, list):
        tl_out["window_count"] = len(raw_tl)
    else:
        missing_groups.append("timeline")
    normalized: Dict[str, Any] = {
        "source": "strata_metrics",
        "captured_at": ts,
        "checked_at": ts,
        "engine": engine_out,
        "totals": totals_out,
        "live": live_out,
        "hardware": hw_out,
        "conversation_cache": cc_out,
        "request_summary": req_out,
        "residency_summary": res_out,
        "timeline_summary": tl_out,
        "missing_groups": missing_groups,
    }
    if str(raw.get("_format") or "").lower() == "prometheus":
        raw_prom = raw.get("prometheus_metrics")
        safe_prom: Dict[str, Any] = {}
        if isinstance(raw_prom, dict):
            for name, value in list(raw_prom.items())[:500]:
                metric_name = str(name)
                if not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", metric_name):
                    continue
                if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value)):
                    safe_prom[metric_name] = float(value)
                elif isinstance(value, list):
                    safe_values = [
                        float(item) for item in value[:32]
                        if isinstance(item, (int, float)) and not isinstance(item, bool) and math.isfinite(float(item))
                    ]
                    if safe_values:
                        safe_prom[metric_name] = safe_values

        def _prom_scalar(*names: str) -> Optional[float]:
            """Use a single unambiguous series; never sum unrelated label dimensions."""
            for metric_name in names:
                value = safe_prom.get(metric_name)
                if isinstance(value, list):
                    if len(value) != 1:
                        continue
                    value = value[0]
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    number = float(value)
                    if math.isfinite(number):
                        return number
            return None

        def _set_metric(
            target: Dict[str, Any],
            field_name: str,
            metric_names: Tuple[str, ...],
            converter: Any,
            scale: float = 1.0,
        ) -> None:
            if target.get(field_name) is not None:
                return
            value = _prom_scalar(*metric_names)
            if value is None:
                return
            converted = converter(value * scale)
            if converted is not None:
                target[field_name] = converted

        # Strata's Prometheus scrape exposes Strata-specific gauges plus vLLM counters.
        _set_metric(engine_out, "max_context", ("strata:engine_max_context",), _as_int_or_none)
        _set_metric(
            totals_out, "prompt_tokens",
            ("vllm:prompt_tokens_total", "vllm:prompt_tokens", "vllm:prefix_cache_queries_total", "vllm:prefix_cache_queries"),
            _as_int_or_none,
        )
        _set_metric(
            totals_out, "output_tokens",
            ("vllm:generation_tokens_total", "vllm:generation_tokens"),
            _as_int_or_none,
        )
        _set_metric(
            totals_out, "prompt_tokens_reused",
            ("vllm:prefix_cache_hits_total", "vllm:prefix_cache_hits", "vllm:prompt_tokens_cached_total", "vllm:prompt_tokens_cached"), _as_int_or_none,
        )
        _set_metric(
            totals_out, "prompt_ms",
            ("strata:totals_prompt_seconds_total",), _as_float_or_none, 1000.0,
        )
        _set_metric(
            totals_out, "decode_ms",
            ("strata:totals_decode_seconds_total",), _as_float_or_none, 1000.0,
        )
        _set_metric(
            totals_out, "drafts_offered",
            ("vllm:spec_decode_num_draft_tokens_total",), _as_int_or_none,
        )
        _set_metric(
            totals_out, "drafts_accepted",
            ("vllm:spec_decode_num_accepted_tokens_total",), _as_int_or_none,
        )
        _set_metric(
            live_out, "queued_requests",
            ("vllm:num_requests_waiting",), _as_int_or_none,
        )
        _set_metric(
            live_out, "kv_cache_usage_pct",
            ("vllm:kv_cache_usage_perc",), _as_float_or_none, 100.0,
        )
        _set_metric(
            live_out, "decode_tok_s",
            ("strata:live_tok_s",), _as_float_or_none,
        )
        _set_metric(
            live_out, "prefill_tok_s",
            ("strata:live_prefill_tok_s_mean",), _as_float_or_none,
        )
        _set_metric(
            live_out, "prompt_read_tokens",
            ("strata:live_prompt_read",), _as_int_or_none,
        )
        _set_metric(
            req_out, "latest_hit_rate",
            ("strata:last_hit_rate",), _as_float_or_none,
        )
        _set_metric(
            req_out, "latest_decode_tok_s",
            ("strata:last_decode_tok_s",), _as_float_or_none,
        )
        _set_metric(hw_out, "cpu_pct", ("strata:cpu",), _as_float_or_none)
        _set_metric(hw_out, "ram_used_bytes", ("strata:ram_used_bytes",), _as_int_or_none)
        _set_metric(hw_out, "ram_total_bytes", ("strata:ram_total_bytes",), _as_int_or_none)

        # Preserve only allow-listed series labels (GPU index/state) and build per-GPU
        # records. Arbitrary labels such as model IDs or user-provided strings are discarded.
        safe_series: Dict[str, List[Dict[str, Any]]] = {}
        raw_series = raw.get("prometheus_series")
        if isinstance(raw_series, dict):
            for name, rows in list(raw_series.items())[:500]:
                metric_name = str(name)
                if not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", metric_name) or not isinstance(rows, list):
                    continue
                clean_rows: List[Dict[str, Any]] = []
                for item in rows[:32]:
                    if not isinstance(item, dict):
                        continue
                    value = item.get("value")
                    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)):
                        continue
                    raw_labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
                    labels: Dict[str, str] = {}
                    gpu_label = raw_labels.get("gpu")
                    if isinstance(gpu_label, str) and re.fullmatch(r"\d{1,3}", gpu_label):
                        gpu_index = int(gpu_label)
                        if 0 <= gpu_index <= 255:
                            labels["gpu"] = str(gpu_index)
                    state_label = raw_labels.get("state")
                    if isinstance(state_label, str) and state_label in {
                        "idle", "running", "waiting", "processing", "busy", "queued", "prefill", "decode"
                    }:
                        labels["state"] = state_label
                    if labels:
                        clean_rows.append({"labels": labels, "value": float(value)})
                if clean_rows:
                    safe_series[metric_name] = clean_rows

        state_rows = safe_series.get("strata:live_state") or []
        active_states = [
            row["labels"]["state"] for row in state_rows
            if "state" in row.get("labels", {}) and row.get("value", 0.0) > 0
        ]
        if live_out.get("state") is None and active_states:
            state_priority = (
                "running", "processing", "decode", "prefill", "busy", "waiting", "queued", "idle"
            )
            live_out["state"] = next(
                (state for state in state_priority if state in active_states),
                active_states[0],
            )

        gpu_metric_fields = {
            "strata:gpu_util": ("gpu_util_pct", _as_float_or_none),
            "strata:gpu_mem_used_bytes": ("gpu_mem_used_bytes", _as_int_or_none),
            "strata:gpu_mem_total_bytes": ("gpu_mem_total_bytes", _as_int_or_none),
            "strata:gpu_temp_celsius": ("gpu_temp_c", _as_float_or_none),
            "strata:gpu_power_watts": ("gpu_power_w", _as_float_or_none),
        }
        gpu_rows: Dict[str, Dict[str, Any]] = {}
        ambiguous_gpu_metrics: List[Dict[str, Any]] = []
        ambiguous_keys: set[Tuple[str, str]] = set()
        for metric_name, (field_name, converter) in gpu_metric_fields.items():
            series_rows = safe_series.get(metric_name) or []
            if not series_rows:
                continue
            for item in series_rows:
                raw_gpu = (item.get("labels") or {}).get("gpu")
                if not isinstance(raw_gpu, str) or not re.fullmatch(r"\d{1,3}", raw_gpu):
                    # Never fabricate GPU 0 for series missing an explicit numeric gpu label.
                    continue
                gpu_id = str(int(raw_gpu))
                converted = converter(item.get("value"))
                if converted is None:
                    continue
                pair = (gpu_id, field_name)
                if pair in ambiguous_keys:
                    continue
                row = gpu_rows.setdefault(gpu_id, {"id": gpu_id})
                if field_name in row:
                    # Reject silent last-write-wins on duplicate (gpu_id, field_name) series.
                    row.pop(field_name, None)
                    ambiguous_keys.add(pair)
                    ambiguous_gpu_metrics.append(
                        {
                            "metric": metric_name,
                            "field": field_name,
                            "gpu": gpu_id,
                            "reason": "duplicate_gpu_series",
                        }
                    )
                    continue
                row[field_name] = converted
        gpu_rows = {
            gid: row
            for gid, row in gpu_rows.items()
            if any(k != "id" for k in row)
        }
        if ambiguous_gpu_metrics:
            hw_out["ambiguous_gpu_metrics"] = ambiguous_gpu_metrics
        if gpu_rows:
            ordered_gpu_rows = [gpu_rows[key] for key in sorted(gpu_rows, key=lambda x: int(x))]
            hw_out["gpus"] = ordered_gpu_rows
            hw_out["gpu_count"] = len(ordered_gpu_rows)
            for key in ("gpu_util_pct", "gpu_mem_used_bytes", "gpu_mem_total_bytes", "gpu_temp_c", "gpu_power_w"):
                if hw_out.get(key) is None:
                    val = ordered_gpu_rows[0].get(key)
                    if val is not None:
                        hw_out[key] = val

        if safe_prom:
            normalized["metrics_format"] = "prometheus"
            normalized["prometheus_metrics"] = safe_prom
        if safe_series:
            normalized["prometheus_series"] = safe_series

        # These groups are no longer wholly absent when Prometheus supplied canonical data.
        for group_name, group_data in (
            ("engine", engine_out),
            ("totals", totals_out),
            ("live", live_out),
            ("hardware", hw_out),
            ("requests", req_out),
        ):
            if group_data and group_name in missing_groups:
                missing_groups.remove(group_name)
    return normalized
# ----------------------------------------------------------------------
# STR-06: Defensive JSON / JSONL parser for read-only `strata scan`
# ----------------------------------------------------------------------
def parse_strata_scan_output(stdout: str, stderr: str = "", returncode: int = 0) -> Dict[str, Any]:
    """
    Parse `strata scan <path> --output json` output supporting both single JSON documents
    and JSONL streams (progress events + final result event).
    """
    raw_out = (stdout or "").strip()
    raw_err = (stderr or "").strip()
    parsed_events: List[Dict[str, Any]] = []
    result_obj: Optional[Dict[str, Any]] = None
    parse_mode = "empty"
    if raw_out:
        # Path A: Try single JSON document first
        try:
            doc = json.loads(raw_out)
            if isinstance(doc, dict):
                result_obj = doc
                parsed_events.append(doc)
                parse_mode = "json"
            elif isinstance(doc, list):
                dict_items = [x for x in doc if isinstance(x, dict)]
                parsed_events.extend(dict_items)
                if dict_items:
                    result_obj = dict_items[-1]
                parse_mode = "json_list"
        except Exception:
            # Path B: Parse line-by-line JSONL (progress + result events)
            parse_mode = "jsonl"
            for line in raw_out.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    item = json.loads(stripped)
                except Exception:
                    continue
                if isinstance(item, dict):
                    parsed_events.append(item)
                    ev_type = str(item.get("event") or item.get("type") or "").strip().lower()
                    if ev_type in ("result", "summary", "done", "complete") or any(
                        k in item for k in ("found", "missing", "files", "assets")
                    ):
                        result_obj = item
            if result_obj is None and parsed_events:
                result_obj = parsed_events[-1]
    found_files: List[str] = []
    missing_files: List[str] = []
    optional_files: List[str] = []
    if isinstance(result_obj, dict):
        # Unwrap nested `result` payload if JSONL wraps it
        inner = result_obj.get("result") if isinstance(result_obj.get("result"), dict) else result_obj
        for k, target in (
            ("found", found_files),
            ("present", found_files),
            ("missing", missing_files),
            ("optional", optional_files),
        ):
            val = inner.get(k)
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, str):
                        target.append(item)
                    elif isinstance(item, dict):
                        label = item.get("name") or item.get("file") or item.get("kind") or item.get("role")
                        if label:
                            target.append(str(label))
    status = "ok" if (returncode == 0 and result_obj is not None) else (
        "diagnostic_nonzero" if returncode != 0 else "unparseable_output"
    )
    return {
        "ok": returncode == 0 and result_obj is not None,
        "status": status,
        "exit_code": int(returncode),
        "parse_mode": parse_mode,
        "events_count": len(parsed_events),
        "found": found_files,
        "missing": missing_files,
        "optional": optional_files,
        "summary": (
            f"Scan complete: {len(found_files)} found, {len(missing_files)} missing, "
            f"{len(optional_files)} optional."
            if result_obj is not None
            else (raw_err[:240] or raw_out[:240] or f"strata scan exited with code {returncode}")
        ),
        "stderr_preview": raw_err[:400],
        "stdout_preview": raw_out[:400] if result_obj is None else "",
    }
