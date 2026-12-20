"""OpenAI & OpenAI-Compatible Chat Completions observer adapter."""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

from lapo.review.providers.base import ObserverProvider, ObserverProviderError, extract_json_object


class OpenAIObserverProvider(ObserverProvider):
    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        history: Optional[Sequence[Mapping[str, str]]] = None,
    ) -> Dict[str, Any]:
        if not self.settings.model:
            raise ObserverProviderError("OpenAI observer model is not configured.", category="configuration_error")
        endpoint = self.settings.base_url.rstrip("/") + "/chat/completions"
        messages: List[Dict[str, str]] = [{"role": "system", "content": str(system_prompt)}]
        if history:
            for item in history:
                role = str(item.get("role") or "").strip().lower()
                text = str(item.get("content") or "")
                if role in ("user", "assistant") and text:
                    messages.append({"role": role, "content": text})
        messages.append({"role": "user", "content": str(user_prompt)})

        payload: Dict[str, Any] = {
            "model": self.settings.model,
            "messages": messages,
            # Omit temperature for compatibility with reasoning models that
            # accept max_completion_tokens but reject sampling parameters.
            "max_completion_tokens": int(self.settings.max_output_tokens),
            "response_format": {"type": "json_object"},
        }
        api_key = self._api_key()
        headers = {"Content-Type": "application/json"}
        if api_key and api_key.strip().lower() not in ("local-no-key", "none", "no-key"):
            headers["Authorization"] = "Bearer " + api_key
        try:
            data = self._post_json(
                endpoint,
                payload,
                headers,
                api_key=api_key,
            )
        except ObserverProviderError as first_err:
            # Compatibility fallback for OpenAI-compatible routers/models (NVIDIA NIM, OpenRouter,
            # 9Router, local servers) that reject `max_completion_tokens` or `response_format`
            # (sometimes with generic 400/422 messages that omit the field name).
            msg_low = str(first_err).lower()
            is_400 = "http 400" in msg_low or "http 422" in msg_low
            if not is_400:
                raise
            fallback_payload = dict(payload)
            changed = False
            if "max_completion_tokens" in fallback_payload:
                fallback_payload["max_tokens"] = fallback_payload.pop("max_completion_tokens")
                changed = True
            if "response_format" in fallback_payload:
                fallback_payload.pop("response_format", None)
                changed = True
            if not changed:
                raise
            data = self._post_json(
                endpoint,
                fallback_payload,
                headers,
                api_key=api_key,
            )

        usage_raw = data.get("usage")
        if isinstance(usage_raw, dict):
            self.last_usage = {
                "prompt_tokens": int(usage_raw.get("prompt_tokens") or 0),
                "completion_tokens": int(usage_raw.get("completion_tokens") or 0),
                "total_tokens": int(usage_raw.get("total_tokens") or 0),
            }
        else:
            self.last_usage = {}

        try:
            choice = data["choices"][0]
            finish_reason = str(choice.get("finish_reason") or "").lower()
            message = choice["message"]
            if message.get("refusal"):
                raise ObserverProviderError(
                    "OpenAI declined the observer review request.",
                    category="provider_refusal",
                )
            content = message.get("content")
        except ObserverProviderError:
            raise
        except (KeyError, IndexError, TypeError) as exc:
            raise ObserverProviderError(
                "OpenAI observer response is missing choices[0].message.content.",
                category="invalid_response",
            ) from exc
        if isinstance(content, list):
            content = "".join(str(x.get("text") or "") for x in content if isinstance(x, dict))
        text_content = str(content or "").strip()
        reasoning_text = str(message.get("reasoning_content") or message.get("reasoning") or "").strip()

        if finish_reason == "length":
            # Reasoning models may still have emitted a complete JSON object before hitting length.
            if text_content:
                try:
                    return extract_json_object(text_content)
                except ObserverProviderError:
                    pass
            if reasoning_text:
                try:
                    parsed_r = extract_json_object(reasoning_text)
                    if isinstance(parsed_r.get("findings"), list):
                        return parsed_r
                except ObserverProviderError:
                    pass
            raise ObserverProviderError(
                f"Observer output was truncated by max_output_tokens ({self.settings.max_output_tokens}); "
                "model likely spent its budget on reasoning tokens.",
                category="response_truncated",
            )
        if not text_content and reasoning_text:
            try:
                parsed_r = extract_json_object(reasoning_text)
                if isinstance(parsed_r.get("findings"), list):
                    return parsed_r
            except ObserverProviderError:
                pass
        return extract_json_object(text_content)
