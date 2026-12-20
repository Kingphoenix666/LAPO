"""Shared, secret-safe HTTP and configuration primitives for observer providers."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

import requests

from lapo.adapters.provider_compat import (
    classify_endpoint_http_error,
    parse_retry_after_seconds,
    redact_secrets,
    sanitize_url,
)
from lapo.config import (
    is_private_network_url,
    normalize_proxy_url,
    probe_proxy_tcp,
    resolve_active_proxy,
)


VALID_LAYA_TIERS: Tuple[str, ...] = ("SIMPLE", "NORMAL", "COMPLEX", "CRITICAL")


def normalize_laya_tiers(raw: Any, *, allow_empty: bool = False) -> Tuple[str, ...]:
    """
    Normalize Laya complexity-tier assignments for an observer agent.
    None -> all 4 tiers (backward compatible). Preserves canonical SIMPLE/NORMAL/COMPLEX/CRITICAL order.
    """
    if raw is None:
        return VALID_LAYA_TIERS
    if isinstance(raw, str):
        stripped = raw.strip().upper()
        if not stripped or stripped in ("ALL", "*"):
            return VALID_LAYA_TIERS
        items = [part.strip().upper() for part in re.split(r"[,|/\s]+", stripped) if part.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(x or "").strip().upper() for x in raw if str(x or "").strip()]
    else:
        raise ValueError(f"laya_tiers must be a list of tier names from {VALID_LAYA_TIERS} (got {type(raw).__name__}).")

    if not items:
        if allow_empty:
            return ()
        raise ValueError("Observer must be assigned to at least one Laya tier (SIMPLE, NORMAL, COMPLEX, CRITICAL).")

    unknown = [t for t in items if t not in VALID_LAYA_TIERS]
    if unknown:
        raise ValueError(f"Unsupported Laya tier(s): {unknown}. Allowed: {', '.join(VALID_LAYA_TIERS)}.")
    chosen = set(items)
    return tuple(t for t in VALID_LAYA_TIERS if t in chosen)


def format_laya_tiers(tiers: Sequence[str]) -> str:
    """Compact human-readable summary of Laya tier assignments for GUI tables."""
    norm = normalize_laya_tiers(list(tiers) if tiers else None, allow_empty=True)
    if not norm or len(norm) == len(VALID_LAYA_TIERS):
        return "All (4)"
    label_map = {
        "SIMPLE": "Simple",
        "NORMAL": "Normal",
        "COMPLEX": "Complex",
        "CRITICAL": "Critical",
    }
    return ", ".join(label_map.get(t, t) for t in norm)


class ObserverProviderError(RuntimeError):
    """Sanitized provider failure safe to display in LAPO logs and reports."""

    def __init__(self, message: str, *, category: str = "provider_error", retryable: bool = False):
        super().__init__(str(message)[:500])
        self.category = str(category)
        self.retryable = bool(retryable)


@dataclass(frozen=True)
class ObserverProviderConfig:
    provider_id: str
    provider_type: str
    model: str
    credential_key_id: str
    base_url: str = ""
    enabled: bool = False
    timeout_s: float = 150.0
    max_retries: int = 1
    max_output_tokens: int = 16384
    context_window: Optional[int] = None
    reset_threshold_pct: float = 0.80
    use_proxy: Optional[bool] = None
    laya_tiers: Tuple[str, ...] = VALID_LAYA_TIERS

    @classmethod
    def from_dict(cls, provider_id: str, raw: Mapping[str, Any]) -> "ObserverProviderConfig":
        if not isinstance(raw, Mapping):
            raise ValueError(f"Observer provider '{provider_id}' settings must be an object.")
        default_kind = "gemini" if str(provider_id).strip().lower() == "gemini" else "openai"
        kind = str(raw.get("provider_type") or default_kind).strip().lower()
        if kind in ("openai_compatible", "openai-compatible"):
            kind = "openai"
        if kind not in ("openai", "gemini"):
            raise ValueError(f"Unsupported observer provider_type for '{provider_id}': {kind!r}.")
        if "enabled" in raw and not isinstance(raw.get("enabled"), bool):
            raise ValueError(f"Observer provider '{provider_id}' enabled must be a JSON boolean.")
        model = str(raw.get("model") or "").strip()
        key_id = str(raw.get("credential_key_id") or "").strip()
        if key_id:
            if len(key_id) > 128 or any(ch in key_id for ch in ("\x00", "\r", "\n")):
                raise ValueError(f"Observer provider '{provider_id}' credential_key_id is invalid.")
            looks_like_secret = (
                re.search(r"(?i)\bsk-(?:proj-|svcacct-|or-v1-|ant-)?[A-Za-z0-9_-]{12,}\b", key_id)
                or re.search(r"(?i)\bnvapi-[A-Za-z0-9_-]{12,}\b", key_id)
                or re.search(r"\bAIza[0-9A-Za-z_-]{20,}\b", key_id)
                or re.search(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b", key_id)
                or key_id.lower().startswith("bearer ")
                or "=" in key_id
            )
            if looks_like_secret:
                raise ValueError(
                    f"Observer provider '{provider_id}' credential_key_id looks like a secret value; "
                    "store the API key in CredentialStore and enter only its non-secret key ID."
                )
        base = str(raw.get("base_url") or "").strip()
        default_base = (
            "https://api.openai.com/v1"
            if kind == "openai"
            else "https://generativelanguage.googleapis.com/v1beta"
        )
        base = base or default_base
        parsed = urlparse(base)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Observer provider '{provider_id}' base_url must be an absolute HTTP(S) URL.")
        if parsed.scheme == "http" and not is_private_network_url(base):
            raise ValueError(
                f"Observer provider '{provider_id}' must use HTTPS for non-private network endpoints."
            )
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError(f"Observer provider '{provider_id}' base_url must not contain credentials, query, or fragment.")
        timeout = float(raw.get("timeout_s", 150.0))
        retries = int(raw.get("max_retries", 1))
        output = int(raw.get("max_output_tokens", 16384))
        if not (5.0 <= timeout <= 300.0):
            raise ValueError("observer provider timeout_s must be between 5 and 300 seconds.")
        if not (0 <= retries <= 3):
            raise ValueError("observer provider max_retries must be between 0 and 3.")
        if not (256 <= output <= 32768):
            raise ValueError("observer provider max_output_tokens must be between 256 and 32768.")
        raw_ctx = raw.get("context_window")
        context_window: Optional[int] = None
        if raw_ctx is not None and str(raw_ctx).strip() not in ("", "0", "auto", "Auto", "none", "None"):
            try:
                ctx_int = int(raw_ctx)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"observer provider context_window must be an integer (got {raw_ctx!r}).") from exc
            if not (4096 <= ctx_int <= 4_000_000):
                raise ValueError("observer provider context_window must be between 4096 and 4,000,000 tokens.")
            context_window = ctx_int
        raw_reset = raw.get("reset_threshold_pct", 0.80)
        try:
            reset_pct = float(raw_reset if raw_reset is not None else 0.80)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"observer provider reset_threshold_pct must be numeric (got {raw_reset!r}).") from exc
        if reset_pct > 1.0:
            reset_pct = reset_pct / 100.0
        if not (0.40 <= reset_pct <= 0.95):
            raise ValueError("observer provider reset_threshold_pct must be between 40% (0.40) and 95% (0.95).")
        raw_use_proxy = raw.get("use_proxy")
        use_proxy: Optional[bool] = None
        if raw_use_proxy is not None:
            if not isinstance(raw_use_proxy, bool):
                raise ValueError(f"Observer provider '{provider_id}' use_proxy must be a JSON boolean.")
            use_proxy = raw_use_proxy
        laya_tiers = normalize_laya_tiers(raw.get("laya_tiers"))
        return cls(
            provider_id=str(provider_id).strip().lower(),
            provider_type=kind,
            model=model,
            credential_key_id=key_id,
            base_url=base.rstrip("/"),
            enabled=bool(raw.get("enabled", False)),
            timeout_s=timeout,
            max_retries=retries,
            max_output_tokens=output,
            context_window=context_window,
            reset_threshold_pct=round(reset_pct, 4),
            use_proxy=use_proxy,
            laya_tiers=laya_tiers,
        )


def extract_json_object(raw_text: str) -> Dict[str, Any]:
    """Parse one JSON object, tolerating a surrounding Markdown code fence only."""
    text = str(raw_text or "").strip()
    if not text:
        raise ObserverProviderError("Provider returned an empty response.", category="empty_response")
    if text.startswith("```"):
        text = re.sub(r"^\`\`\`(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*\`\`\`$", "", text)
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            raise ObserverProviderError("Provider response did not contain a JSON object.", category="invalid_json")
        try:
            value = json.loads(text[start : end + 1])
        except (TypeError, ValueError) as exc:
            raise ObserverProviderError("Provider returned malformed JSON.", category="invalid_json") from exc
    if not isinstance(value, dict):
        raise ObserverProviderError("Provider response must be a JSON object.", category="invalid_schema")
    return value


class ObserverProvider:
    """Base class implementing vault lookup, proxy policy, retry, and redacted errors."""

    def __init__(self, settings: ObserverProviderConfig, credential_store: Any, runtime_config: Any = None):
        self.settings = settings
        self.credential_store = credential_store
        self.runtime_config = runtime_config
        self.last_usage: Dict[str, int] = {}
        self.last_route: str = ""

    def _api_key(self) -> str:
        key_id = self.settings.credential_key_id
        if not key_id:
            raise ObserverProviderError(
                f"Credential key ID is not configured for observer '{self.settings.provider_id}'.",
                category="missing_credential",
            )
        try:
            secret = self.credential_store.get_secret("provider_api_keys", key_id)
        except Exception as exc:
            raise ObserverProviderError(
                f"Could not read the configured credential for observer '{self.settings.provider_id}'.",
                category="credential_store_error",
            ) from exc
        if not secret:
            raise ObserverProviderError(
                f"Credential '{key_id}' is missing or revoked in the provider API-key vault.",
                category="missing_credential",
            )
        return str(secret)

    def _candidate_proxy_routes(self, endpoint: str) -> List[Tuple[str, Optional[Dict[str, str]]]]:
        """
        Return ordered `(route_label, proxies_dict)` candidates for this endpoint.
        When proxy routing is enabled and both primary and fallback proxies are configured
        and TCP-reachable, both are returned so `_post_json` can automatically fail over
        on mid-connection drops (`RemoteDisconnected`, `ProxyError`, `Timeout`, etc.).
        """
        cfg = self.runtime_config
        per_agent = self.settings.use_proxy
        if per_agent is False:
            return [("direct(per-agent proxy=OFF)", {"http": "", "https": ""})]
        if per_agent is None:
            if cfg is None or not bool(getattr(cfg, "route_api_via_proxy", False)):
                return [("direct/system_default", None)]
        # Private/local endpoints are intentionally not routed through an external proxy.
        from lapo.adapters.provider_compat import is_local_or_private_endpoint
        if is_local_or_private_endpoint(endpoint):
            return [("direct(local/LAN)", {"http": "", "https": ""})]
        if cfg is None:
            raise ObserverProviderError(
                f"Observer '{self.settings.provider_id}' requires proxy routing, but no LAPO proxy configuration is available.",
                category="proxy_unreachable",
            )
        primary_raw = getattr(cfg, "primary_proxy", None)
        fallback_raw = getattr(cfg, "fallback_proxy", None)
        proxy, route = resolve_active_proxy(primary_raw, fallback_raw)
        if not proxy or route not in ("primary", "fallback"):
            raise ObserverProviderError(
                f"Observer '{self.settings.provider_id}' proxy is enabled, but no configured primary/fallback proxy is reachable.",
                category="proxy_unreachable",
            )
        norm_active = normalize_proxy_url(proxy) or proxy
        routes: List[Tuple[str, Optional[Dict[str, str]]]] = [
            (f"proxy:{route}({sanitize_url(norm_active)})", {"http": norm_active, "https": norm_active})
        ]
        # Append the secondary configured proxy as an automatic failover route when distinct & TCP-reachable.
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

    def _request_proxies(self, endpoint: str) -> Optional[Dict[str, str]]:
        return self._candidate_proxy_routes(endpoint)[0][1]

    def _post_json(
        self,
        endpoint: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        *,
        api_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        api_key = str(api_key if api_key is not None else self._api_key())
        safe_endpoint = sanitize_url(endpoint)
        timeout = max(5.0, min(float(self.settings.timeout_s), 300.0))
        max_retries = max(0, min(int(self.settings.max_retries), 3))
        routes = self._candidate_proxy_routes(endpoint)
        total_attempts = max(max_retries + 1, len(routes))
        req_headers = dict(headers)
        req_headers.setdefault("Accept", "application/json")
        req_headers.setdefault("Connection", "close")
        route_idx = 0
        tried_routes: List[str] = []
        try:
            payload_bytes = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="replace"))
        except Exception:
            payload_bytes = 0
        payload_kb = max(1, (payload_bytes + 1023) // 1024) if payload_bytes else 0

        for attempt in range(total_attempts):
            route_label, proxies = routes[route_idx]
            self.last_route = route_label
            if not tried_routes or tried_routes[-1] != route_label:
                tried_routes.append(route_label)
            session = requests.Session()
            if proxies is not None:
                # Never let Windows/OS environment proxy variables override explicit LAPO proxy or direct bypass.
                session.trust_env = False
            try:
                try:
                    response = session.post(
                        endpoint,
                        json=payload,
                        headers=req_headers,
                        timeout=(min(15.0, timeout), timeout),
                        proxies=proxies,
                        allow_redirects=False,
                    )
                except requests.RequestException as exc:
                    if attempt + 1 < total_attempts:
                        if len(routes) > 1:
                            # Automatically fail over to fallback proxy on RemoteDisconnected / ProxyError / Timeout
                            route_idx = (route_idx + 1) % len(routes)
                            time.sleep(1.0)
                        else:
                            time.sleep(min(2.0 * (attempt + 1), 8.0))
                        continue
                    detail = redact_secrets(str(exc), api_key)
                    route_summary = " -> ".join(tried_routes)
                    size_note = f", {payload_kb}KB" if payload_kb else ""
                    raise ObserverProviderError(
                        f"Observer provider request failed at {safe_endpoint} [via {route_summary}{size_note}]: {detail[:200]}",
                        category="network_error",
                        retryable=True,
                    ) from exc

                if 200 <= response.status_code < 300:
                    body = getattr(response, "content", b"")
                    if isinstance(body, str):
                        body_size = len(body.encode("utf-8", errors="replace"))
                    else:
                        body_size = len(body or b"")
                    if body_size > 2 * 1024 * 1024:
                        raise ObserverProviderError(
                            "Observer provider response exceeded the 2 MiB safety limit.",
                            category="response_too_large",
                        )
                    try:
                        data = response.json()
                    except ValueError as exc:
                        raise ObserverProviderError(
                            f"Observer provider returned invalid JSON at {safe_endpoint}.",
                            category="invalid_response",
                        ) from exc
                    if not isinstance(data, dict):
                        raise ObserverProviderError("Observer provider returned a non-object response.", category="invalid_response")
                    return data

                detail = redact_secrets(response.text[:1000], api_key)
                classification = classify_endpoint_http_error(endpoint, response.status_code, detail)
                retryable = bool(classification.get("retryable"))
                if retryable and attempt + 1 < total_attempts:
                    if response.status_code in (407, 502, 503, 504) and len(routes) > 1:
                        route_idx = (route_idx + 1) % len(routes)
                    delay = parse_retry_after_seconds(response.headers, default_s=min(3.0 * (attempt + 1), 12.0), max_s=30.0)
                    time.sleep(max(0.0, float(delay or 0.0)))
                    continue
                route_summary = " -> ".join(tried_routes)
                raise ObserverProviderError(
                    f"Observer provider HTTP {response.status_code} ({classification.get('category')}) at {safe_endpoint} [via {route_summary}]: {detail[:200]}",
                    category=str(classification.get("category") or "http_error"),
                    retryable=retryable,
                )
            finally:
                session.close()
        raise ObserverProviderError("Observer provider request exhausted retries.", category="retry_exhausted")

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        history: Optional[Sequence[Mapping[str, str]]] = None,
    ) -> Dict[str, Any]:
        raise NotImplementedError
