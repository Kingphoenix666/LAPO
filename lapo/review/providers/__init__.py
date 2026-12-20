"""Provider adapters for LAPO's internal observer runner.

Adapters use the existing requests dependency and are independent of MCP, Strata,
Laya, and the Executor adapter.
"""
from lapo.review.providers.base import (
    VALID_LAYA_TIERS,
    ObserverProviderConfig,
    ObserverProviderError,
    ObserverProvider,
    extract_json_object,
    format_laya_tiers,
    normalize_laya_tiers,
)
from lapo.review.providers.discovery import (
    PROVIDER_PRESETS,
    PROVIDER_PRESETS_BY_LABEL,
    ProviderPreset,
    fetch_provider_models,
    format_context_window,
    infer_known_context_window,
    make_unique_observer_id,
    normalize_provider_base_url,
    parse_context_window_input,
)
from lapo.review.providers.openai_provider import OpenAIObserverProvider
from lapo.review.providers.gemini_provider import GeminiObserverProvider

__all__ = [
    "VALID_LAYA_TIERS",
    "ObserverProviderConfig",
    "ObserverProviderError",
    "ObserverProvider",
    "PROVIDER_PRESETS",
    "PROVIDER_PRESETS_BY_LABEL",
    "ProviderPreset",
    "extract_json_object",
    "fetch_provider_models",
    "format_context_window",
    "format_laya_tiers",
    "infer_known_context_window",
    "make_unique_observer_id",
    "normalize_laya_tiers",
    "normalize_provider_base_url",
    "parse_context_window_input",
    "OpenAIObserverProvider",
    "GeminiObserverProvider",
]
