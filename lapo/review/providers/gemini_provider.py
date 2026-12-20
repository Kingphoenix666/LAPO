"""Google Gemini generateContent observer adapter."""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib.parse import quote

from lapo.review.providers.base import ObserverProvider, ObserverProviderError, extract_json_object


class GeminiObserverProvider(ObserverProvider):
    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        history: Optional[Sequence[Mapping[str, str]]] = None,
    ) -> Dict[str, Any]:
        if not self.settings.model:
            raise ObserverProviderError("Gemini observer model is not configured.", category="configuration_error")
        model = quote(self.settings.model, safe="-_.")
        endpoint = self.settings.base_url.rstrip("/") + f"/models/{model}:generateContent"
        contents: List[Dict[str, Any]] = []
        if history:
            for item in history:
                role = str(item.get("role") or "").strip().lower()
                text = str(item.get("content") or "")
                if role in ("user", "assistant", "model") and text:
                    gem_role = "model" if role in ("assistant", "model") else "user"
                    contents.append({"role": gem_role, "parts": [{"text": text}]})
        contents.append({"role": "user", "parts": [{"text": str(user_prompt)}]})

        payload = {
            "systemInstruction": {"parts": [{"text": str(system_prompt)}]},
            "contents": contents,
            "generationConfig": {
                "temperature": 0.1,
                "maxOutputTokens": int(self.settings.max_output_tokens),
                "responseMimeType": "application/json",
            },
        }
        api_key = self._api_key()
        data = self._post_json(
            endpoint,
            payload,
            {
                "x-goog-api-key": api_key,
                "Content-Type": "application/json",
            },
            api_key=api_key,
        )

        usage_raw = data.get("usageMetadata")
        if isinstance(usage_raw, dict):
            self.last_usage = {
                "prompt_tokens": int(usage_raw.get("promptTokenCount") or 0),
                "completion_tokens": int(usage_raw.get("candidatesTokenCount") or 0),
                "total_tokens": int(usage_raw.get("totalTokenCount") or 0),
            }
        else:
            self.last_usage = {}

        try:
            candidates = data["candidates"]
            candidate = candidates[0]
            finish_reason = str(candidate.get("finishReason") or "").upper()
            if finish_reason == "MAX_TOKENS":
                raise ObserverProviderError(
                    "Gemini observer output was truncated by the output-token limit.",
                    category="response_truncated",
                )
            if finish_reason in ("SAFETY", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII"):
                raise ObserverProviderError(
                    f"Gemini blocked the observer response ({finish_reason.lower()}).",
                    category="provider_blocked",
                )
            parts = candidate["content"]["parts"]
            content = "".join(str(part.get("text") or "") for part in parts if isinstance(part, dict))
        except ObserverProviderError:
            raise
        except (KeyError, IndexError, TypeError) as exc:
            raise ObserverProviderError(
                "Gemini observer response is missing candidates[0].content.parts.",
                category="invalid_response",
            ) from exc
        return extract_json_object(content)
