"""
Live Provider Model Discovery, Context-Window Detection & Observer ID Generation.

Supports fetching available model catalogs from any OpenAI-compatible endpoint
(OpenAI, NVIDIA NIM, OpenRouter, 9Router, DeepSeek, Groq, Together, LM Studio,
Ollama, llama.cpp, custom routers) as well as Google Gemini (`/v1beta/models`),
detecting each model's chat context window when available, and respecting LAPO's
active proxy configuration and strict secret-redaction rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlencode, urlparse

import requests

from lapo.adapters.provider_compat import (
    classify_endpoint_http_error,
    is_local_or_private_endpoint,
    redact_secrets,
    sanitize_url,
)
from lapo.config import (
    is_private_network_url,
    normalize_proxy_url,
    probe_proxy_tcp,
    resolve_active_proxy,
)
from lapo.review.providers.base import ObserverProviderError

_MAX_CATALOG_BYTES = 8 * 1024 * 1024  # 8 MiB safety cap for large aggregators (e.g. OpenRouter)
_LOCALHOST = "127.0.0.1"


@dataclass(frozen=True)
class ProviderPreset:
    label: str
    provider_type: str
    base_url: str
    default_vault_key_id: str
    default_id_prefix: str
    requires_api_key: bool = True


PROVIDER_PRESETS: Tuple[ProviderPreset, ...] = (
    ProviderPreset(
        label="Custom (OpenAI-Compatible)",
        provider_type="openai_compatible",
        base_url="",
        default_vault_key_id="provider-custom",
        default_id_prefix="",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="NVIDIA NIM (integrate.api.nvidia.com)",
        provider_type="openai_compatible",
        base_url="https://integrate.api.nvidia.com/v1",
        default_vault_key_id="provider-nvidia",
        default_id_prefix="nv",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="OpenRouter (openrouter.ai)",
        provider_type="openai_compatible",
        base_url="https://openrouter.ai/api/v1",
        default_vault_key_id="provider-openrouter",
        default_id_prefix="or",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="9Router (Local port 20128)",
        provider_type="openai_compatible",
        base_url="http://" + _LOCALHOST + ":20128/v1",
        default_vault_key_id="provider-9router",
        default_id_prefix="9r",
        requires_api_key=False,
    ),
    ProviderPreset(
        label="OpenAI (api.openai.com)",
        provider_type="openai",
        base_url="https://api.openai.com/v1",
        default_vault_key_id="provider-openai",
        default_id_prefix="openai",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="Google Gemini (generativelanguage.googleapis.com)",
        provider_type="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        default_vault_key_id="provider-gemini",
        default_id_prefix="gemini",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="DeepSeek (api.deepseek.com)",
        provider_type="openai_compatible",
        base_url="https://api.deepseek.com/v1",
        default_vault_key_id="provider-deepseek",
        default_id_prefix="ds",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="Groq (api.groq.com)",
        provider_type="openai_compatible",
        base_url="https://api.groq.com/openai/v1",
        default_vault_key_id="provider-groq",
        default_id_prefix="groq",
        requires_api_key=True,
    ),
    ProviderPreset(
        label="Local Ollama / LM Studio / llama.cpp",
        provider_type="openai_compatible",
        base_url="http://" + _LOCALHOST + ":11434/v1",
        default_vault_key_id="provider-local",
        default_id_prefix="local",
        requires_api_key=False,
    ),
)

PROVIDER_PRESETS_BY_LABEL: Dict[str, ProviderPreset] = {p.label: p for p in PROVIDER_PRESETS}


# Well-known fallback context windows used ONLY when the upstream `/models` payload
# does not report a context length directly.
_KNOWN_CONTEXT_PATTERNS: Tuple[Tuple[str, int], ...] = (
    (r"gemini-2\.5|gemini-2\.0|gemini-1\.5|gemini-3", 1_048_576),
    (r"gpt-4\.1|gpt-5", 1_047_576),
    (r"claude-3\.5|claude-3\.7|claude-4|claude-sonnet-4|claude-opus-4", 200_000),
    (r"\bo1\b|\bo3\b|\bo4-mini\b", 200_000),
    (r"gpt-4o|gpt-4-turbo", 128_000),
    (r"llama-4|llama4", 1_000_000),
    (r"llama-3\.3|llama-3\.2|llama-3\.1|llama3\.1|llama3\.3", 131_072),
    (r"qwen3|qwen-3|qwen2\.5|qwq", 131_072),
    (r"deepseek-r1|deepseek-v3|deepseek-chat|deepseek-reasoner|deepseek-coder", 131_072),
    (r"mistral-large|codestral|devstral|mixtral-8x22b", 131_072),
    (r"kimi-k2|moonshot", 131_072),
    (r"glm-4|glm4", 131_072),
    (r"gemma-3|gemma3", 131_072),
    (r"gemma-2|gemma2", 8_192),
    (r"llama-3(?![.\d])|llama3(?![.\d])", 8_192),
)


def infer_known_context_window(model_id: str) -> int:
    """Return a best-effort known context window (in tokens) from model name, or 0 if unknown."""
    low = str(model_id or "").strip().lower()
    if not low:
        return 0
    for pattern, ctx in _KNOWN_CONTEXT_PATTERNS:
        if re.search(pattern, low):
            return ctx
    # Check explicit size tokens in model name like `128k`, `256k`, `1m`
    m_m = re.search(r"(?:^|[-_/:])(\d+)m(?:$|[-_/:])", low)
    if m_m:
        val = int(m_m.group(1))
        if 1 <= val <= 4:
            return val * 1_000_000
    m_k = re.search(r"(?:^|[-_/:])(\d{2,4})k(?:$|[-_/:])", low)
    if m_k:
        val = int(m_k.group(1))
        if 4 <= val <= 2048:
            return val * 1024
    return 0


def format_context_window(tokens: Optional[int], *, source: str = "") -> str:
    """Human-friendly compact context-window label (e.g. '128K', '1.0M', 'Auto')."""
    try:
        n = int(tokens or 0)
    except (TypeError, ValueError):
        n = 0
    if n <= 0:
        return "Auto"
    if n >= 1_000_000:
        val = n / 1_000_000.0
        txt = f"{val:.1f}M" if abs(val - round(val)) > 0.05 else f"{int(round(val))}M"
    elif n >= 1000:
        # Prefer clean binary-K display when divisible by 1024 (e.g. 131072 -> 128K)
        if n % 1024 == 0:
            txt = f"{n // 1024}K"
        else:
            txt = f"{int(round(n / 1000.0))}K"
    else:
        txt = str(n)
    if source == "inferred":
        return f"~{txt}"
    return txt


def parse_context_window_input(raw: Any) -> Optional[int]:
    """Parse user context-window input such as '128K', '1M', '131072', or blank/'auto' -> None."""
    if raw is None:
        return None
    if isinstance(raw, int):
        if raw <= 0:
            return None
        if not (4096 <= raw <= 4_000_000):
            raise ValueError("Context window must be between 4096 and 4,000,000 tokens (or blank for Auto).")
        return raw
    text = str(raw).strip().lower().lstrip("~").replace(",", "").replace("_", "")
    if not text or text in ("auto", "0", "none", "-"):
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([km])?", text)
    if not m:
        raise ValueError(
            f"Invalid Context Window '{raw}'. Use tokens (e.g. 131072), shorthand (e.g. 128K, 1M), or leave blank for Auto."
        )
    num = float(m.group(1))
    unit = m.group(2) or ""
    if unit == "k":
        val = int(round(num * 1024))
    elif unit == "m":
        val = int(round(num * 1_000_000))
    else:
        val = int(round(num))
    if not (4096 <= val <= 4_000_000):
        raise ValueError("Context window must be between 4096 and 4,000,000 tokens (or blank for Auto).")
    return val


def _extract_positive_int(value: Any) -> int:
    try:
        n = int(value)
        if 1024 <= n <= 10_000_000:
            return n
    except (TypeError, ValueError):
        pass
    return 0


def _extract_model_context_length(item: Dict[str, Any], *, model_id: str, is_gemini: bool) -> Tuple[int, str]:
    """Extract `(context_length, source)` where source is 'api', 'inferred', or 'unknown'."""
    if is_gemini:
        n = _extract_positive_int(item.get("inputTokenLimit"))
        if n > 0:
            return n, "api"

    direct_keys = (
        "context_length",
        "context_window",
        "max_context_length",
        "max_model_len",
        "input_token_limit",
        "inputTokenLimit",
        "n_ctx",
        "max_position_embeddings",
    )
    for k in direct_keys:
        n = _extract_positive_int(item.get(k))
        if n > 0:
            return n, "api"

    # Nested metadata used by OpenRouter, llama.cpp, LiteLLM, 9Router, etc.
    for container_key in ("top_provider", "limits", "meta", "capabilities", "architecture"):
        nested = item.get(container_key)
        if isinstance(nested, dict):
            for k in (
                "context_length",
                "context_window",
                "context",
                "max_context_length",
                "max_input_tokens",
                "n_ctx_train",
                "n_ctx",
            ):
                n = _extract_positive_int(nested.get(k))
                if n > 0:
                    return n, "api"

    inferred = infer_known_context_window(model_id)
    if inferred > 0:
        return inferred, "inferred"
    return 0, "unknown"


def normalize_provider_base_url(base_url: str, provider_type: str = "openai_compatible") -> str:
    """
    Validate and normalize a provider base URL for both model discovery and chat completions.

    - Strips trailing slashes and accidental `/chat/completions` or `/models` suffixes.
    - Enforces HTTPS for public internet hosts; allows HTTP for loopback/private LAN hosts.
    - Rejects embedded credentials, query strings, or fragments.
    """
    kind = str(provider_type or "openai_compatible").strip().lower()
    if kind in ("openai_compatible", "openai-compatible"):
        kind = "openai"
    if kind not in ("openai", "gemini"):
        raise ValueError(f"Unsupported provider_type: {provider_type!r}.")

    raw = str(base_url or "").strip()
    if not raw:
        raw = (
            "https://api.openai.com/v1"
            if kind == "openai"
            else "https://generativelanguage.googleapis.com/v1beta"
        )

    cleaned = raw.rstrip("/")
    for suffix in ("/chat/completions", "/completions", "/models"):
        if cleaned.lower().endswith(suffix):
            cleaned = cleaned[: -len(suffix)].rstrip("/")
            break

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Base URL must be an absolute HTTP(S) URL (e.g. https://integrate.api.nvidia.com/v1).")
    if parsed.scheme == "http" and not is_private_network_url(cleaned):
        raise ValueError("Public remote endpoints must use HTTPS (HTTP is allowed only for localhost/LAN private IPs).")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Base URL must not contain embedded credentials, query parameters, or fragments.")
    return cleaned


def _candidate_discovery_proxy_routes(
    endpoint: str,
    runtime_config: Any = None,
    *,
    use_proxy: Optional[bool] = None,
) -> List[Tuple[str, Optional[Dict[str, str]]]]:
    if use_proxy is False:
        return [("direct(proxy=OFF)", {"http": "", "https": ""})]
    if use_proxy is None:
        if runtime_config is None or not bool(getattr(runtime_config, "route_api_via_proxy", False)):
            return [("direct/system_default", None)]
    if is_local_or_private_endpoint(endpoint):
        return [("direct(local/LAN)", {"http": "", "https": ""})]
    if runtime_config is None:
        raise ObserverProviderError(
            "Proxy routing is enabled for this endpoint, but no LAPO primary/fallback proxy is configured.",
            category="proxy_unreachable",
        )
    primary_raw = getattr(runtime_config, "primary_proxy", None)
    fallback_raw = getattr(runtime_config, "fallback_proxy", None)
    proxy, route = resolve_active_proxy(primary_raw, fallback_raw)
    if not proxy or route not in ("primary", "fallback"):
        raise ObserverProviderError(
            "Proxy routing is enabled, but no configured primary/fallback proxy is reachable.",
            category="proxy_unreachable",
        )
    norm_active = normalize_proxy_url(proxy) or proxy
    routes: List[Tuple[str, Optional[Dict[str, str]]]] = [
        (f"proxy:{route}({sanitize_url(norm_active)})", {"http": norm_active, "https": norm_active})
    ]
    other_label = "fallback" if route == "primary" else "primary"
    other_raw = fallback_raw if route == "primary" else primary_raw
    norm_other = normalize_proxy_url(other_raw)
    if norm_other and norm_other != norm_active:
        try:
            if probe_proxy_tcp(norm_other, timeout=1.2):
                routes.append(
                    (f"proxy:{other_label}({sanitize_url(norm_other)})", {"http": norm_other, "https": norm_other})
                )
        except Exception:
            pass
    return routes


def _resolve_discovery_proxies(
    endpoint: str,
    runtime_config: Any = None,
    *,
    use_proxy: Optional[bool] = None,
) -> Optional[Dict[str, str]]:
    return _candidate_discovery_proxy_routes(endpoint, runtime_config, use_proxy=use_proxy)[0][1]


def _extract_models_from_payload(payload: Any, *, is_gemini: bool) -> List[Dict[str, Any]]:
    raw_items: List[Any] = []
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            raw_items = payload["data"]
        elif isinstance(payload.get("models"), list):
            raw_items = payload["models"]
        elif isinstance(payload.get("items"), list):
            raw_items = payload["items"]

    out: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_items:
        if isinstance(item, str):
            mid = item.strip()
            if mid and mid not in seen:
                seen.add(mid)
                inferred = infer_known_context_window(mid)
                out.append(
                    {
                        "id": mid,
                        "name": mid,
                        "owned_by": "",
                        "context_length": inferred,
                        "context_source": "inferred" if inferred > 0 else "unknown",
                    }
                )
            continue
        if not isinstance(item, dict):
            continue

        if is_gemini:
            methods = item.get("supportedGenerationMethods")
            if isinstance(methods, list) and methods and "generateContent" not in methods:
                continue
            raw_name = str(item.get("name") or item.get("id") or "").strip()
            mid = raw_name[7:] if raw_name.startswith("models/") else raw_name
            display = str(item.get("displayName") or mid).strip()
            owner = "google"
        else:
            mid = str(item.get("id") or item.get("model") or item.get("name") or "").strip()
            display = str(item.get("name") or item.get("display_name") or mid).strip()
            owner = str(item.get("owned_by") or item.get("provider") or item.get("organization") or "").strip()
            if not owner and "/" in mid:
                owner = mid.split("/", 1)[0].strip()

        if not mid or mid in seen:
            continue
        seen.add(mid)
        ctx_len, ctx_src = _extract_model_context_length(item, model_id=mid, is_gemini=is_gemini)
        out.append(
            {
                "id": mid,
                "name": display or mid,
                "owned_by": owner,
                "context_length": ctx_len,
                "context_source": ctx_src,
            }
        )

    out.sort(key=lambda m: (str(m["id"]).lower(), str(m["name"]).lower()))
    return out


def fetch_provider_models(
    *,
    provider_type: str,
    base_url: str,
    api_key: str = "",
    runtime_config: Any = None,
    use_proxy: Optional[bool] = None,
    timeout_s: float = 20.0,
    max_gemini_pages: int = 5,
) -> List[Dict[str, Any]]:
    """
    Query `{base_url}/models` and return a normalized list of available models:
    `[{"id": "...", "name": "...", "owned_by": "...", "context_length": int, "context_source": str}, ...]`.

    API keys are NEVER included in URLs or error messages.
    """
    kind = str(provider_type or "openai_compatible").strip().lower()
    is_gemini = kind == "gemini"
    norm_base = normalize_provider_base_url(base_url, kind)
    clean_key = str(api_key or "").strip()
    endpoint = f"{norm_base}/models"
    safe_endpoint = sanitize_url(endpoint)
    proxies = _resolve_discovery_proxies(endpoint, runtime_config, use_proxy=use_proxy)

    headers: Dict[str, str] = {"Accept": "application/json"}
    if is_gemini:
        if clean_key:
            headers["x-goog-api-key"] = clean_key
    else:
        if clean_key and clean_key.lower() not in ("local-no-key", "none", "no-key"):
            headers["Authorization"] = f"Bearer {clean_key}"

    timeout = max(5.0, min(float(timeout_s or 20.0), 90.0))
    session = requests.Session()
    all_models: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    page_token: Optional[str] = None
    pages = max(1, int(max_gemini_pages)) if is_gemini else 1

    try:
        for _ in range(pages):
            req_url = endpoint
            if is_gemini and page_token:
                req_url = f"{endpoint}?{urlencode({'pageToken': page_token})}"
            try:
                resp = session.get(
                    req_url,
                    headers=headers,
                    timeout=(min(12.0, timeout), timeout),
                    proxies=proxies,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                detail = redact_secrets(str(exc), clean_key)
                raise ObserverProviderError(
                    f"Model fetch failed at {safe_endpoint}: {detail[:240]}",
                    category="network_error",
                    retryable=True,
                ) from exc

            if not (200 <= resp.status_code < 300):
                detail = redact_secrets(str(resp.text or "")[:800], clean_key)
                cls = classify_endpoint_http_error(endpoint, resp.status_code, detail)
                raise ObserverProviderError(
                    f"HTTP {resp.status_code} ({cls.get('category')}) fetching models from {safe_endpoint}: {detail[:240]}",
                    category=str(cls.get("category") or "http_error"),
                    retryable=bool(cls.get("retryable")),
                )

            raw_bytes = getattr(resp, "content", b"")
            if isinstance(raw_bytes, str):
                size = len(raw_bytes.encode("utf-8", errors="replace"))
            else:
                size = len(raw_bytes or b"")
            if size > _MAX_CATALOG_BYTES:
                raise ObserverProviderError(
                    "Model catalog response exceeded the 8 MiB safety limit.",
                    category="response_too_large",
                )

            try:
                payload = resp.json()
            except ValueError as exc:
                raise ObserverProviderError(
                    f"Provider returned invalid JSON from {safe_endpoint}.",
                    category="invalid_response",
                ) from exc

            batch = _extract_models_from_payload(payload, is_gemini=is_gemini)
            for item in batch:
                if item["id"] not in seen_ids:
                    seen_ids.add(item["id"])
                    all_models.append(item)

            if is_gemini and isinstance(payload, dict) and payload.get("nextPageToken"):
                page_token = str(payload["nextPageToken"]).strip()
            else:
                break
    finally:
        session.close()

    all_models.sort(key=lambda m: (str(m["id"]).lower(), str(m["name"]).lower()))
    return all_models


def make_unique_observer_id(
    model_id: str,
    *,
    prefix: str = "",
    existing_ids: Iterable[str] = (),
) -> str:
    """
    Build a clean, valid, collision-free LAPO observer key (`<= 48` chars, `[a-z0-9_.-]`)
    from an upstream model ID such as `meta/llama-3.3-70b-instruct` or `anthropic/claude-3.7-sonnet:thinking`.
    """
    used = {str(x or "").strip().lower() for x in existing_ids if str(x or "").strip()}
    raw_model = str(model_id or "").strip().lower()
    if raw_model.startswith("models/"):
        raw_model = raw_model[7:]

    clean_prefix = re.sub(r"[^a-z0-9_.-]+", "_", str(prefix or "").strip().lower()).strip("_.-")
    slug_model = re.sub(r"[^a-z0-9_.-]+", "_", raw_model).strip("_.-")
    slug_model = re.sub(r"_+", "_", slug_model)
    if not slug_model:
        slug_model = "model"

    if clean_prefix and not slug_model.startswith(clean_prefix + "_") and not slug_model.startswith(clean_prefix + "-"):
        base = f"{clean_prefix}_{slug_model}"
    else:
        base = slug_model

    base = base[:44].rstrip("_.-") or "observer"
    if base not in used:
        return base

    idx = 2
    while True:
        suffix = f"_{idx}"
        candidate = f"{base[: 48 - len(suffix)].rstrip('_.-')}{suffix}"
        if candidate not in used:
            return candidate
        idx += 1
