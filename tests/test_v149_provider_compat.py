"""Unit tests for v1.4.9 provider-neutral capability contract, redaction,
endpoint-aware HTTP classification, Retry-After parsing, and narrow compatibility retries.
"""
from __future__ import annotations
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from lapo.adapters.provider_compat import (
    classify_endpoint_http_error,
    classify_provider_category,
    detect_rejected_optional_param,
    parse_retry_after_seconds,
    redact_credentials_for_journal,
    redact_secrets,
    sanitize_url,
    should_probe_strata_endpoints,
)
from lapo.models import (
    CAPABILITY_METHOD_DETECTED,
    CAPABILITY_METHOD_UNKNOWN,
    CAPABILITY_METHOD_VERIFIED,
    CAPABILITY_SUPPORTED,
    CAPABILITY_UNKNOWN,
    RuntimeCapabilities,
)
class TestRuntimeCapabilitiesMethodExtension(unittest.TestCase):
    def test_backward_compatible_default_serialization(self) -> None:
        rc = RuntimeCapabilities()
        d = rc.to_dict()
        # No capability_methods key emitted when unset (backward compatible with v1.4.8 dicts)
        self.assertNotIn("capability_methods", d)
        self.assertEqual(rc.get_capability_method("chat_completions"), CAPABILITY_METHOD_UNKNOWN)
    def test_method_round_trip_and_v148_from_dict(self) -> None:
        rc = RuntimeCapabilities(provider="lm_studio", model_id="qwen-coder")
        rc.set_capability("chat_completions", CAPABILITY_SUPPORTED, "/chat/completions", method=CAPABILITY_METHOD_VERIFIED)
        rc.set_capability("models_endpoint", CAPABILITY_SUPPORTED, "/v1/models", method=CAPABILITY_METHOD_DETECTED)
        d = rc.to_dict()
        self.assertEqual(d["capability_methods"]["chat_completions"], CAPABILITY_METHOD_VERIFIED)
        self.assertEqual(d["capability_methods"]["models_endpoint"], CAPABILITY_METHOD_DETECTED)
        restored = RuntimeCapabilities.from_dict(d)
        self.assertEqual(restored.get_capability("chat_completions"), CAPABILITY_SUPPORTED)
        self.assertEqual(restored.get_capability_method("chat_completions"), CAPABILITY_METHOD_VERIFIED)
        self.assertEqual(restored.get_capability_method("vision"), CAPABILITY_METHOD_UNKNOWN)
        # v1.4.8 dict without capability_methods loads cleanly
        legacy_dict = {
            "provider": "strata",
            "model_id": "qwen4",
            "capabilities": {"vision": CAPABILITY_UNKNOWN},
            "capability_sources": {},
        }
        legacy_rc = RuntimeCapabilities.from_dict(legacy_dict)
        self.assertEqual(legacy_rc.provider, "strata")
        self.assertEqual(legacy_rc.capability_methods, {})
class TestSanitizationAndRedaction(unittest.TestCase):
    def test_sanitize_url_strips_userinfo_and_sensitive_query(self) -> None:
        raw = "https://alice:s3cr3t@api.example.com:8443/v1?api_key=sk-live-999&org=acme&token=xyz#frag"
        cleaned = sanitize_url(raw)
        self.assertEqual(cleaned, "https://api.example.com:8443/v1?org=acme")
        self.assertNotIn("alice", cleaned)
        self.assertNotIn("s3cr3t", cleaned)
        self.assertNotIn("sk-live-999", cleaned)
        self.assertNotIn("xyz", cleaned)
        self.assertNotIn("#frag", cleaned)
    def test_redact_secrets_covers_bearer_x_api_key_and_urls(self) -> None:
        msg = (
            "Failed calling https://u:p@host/v1?key=topsecret123 with "
            "Authorization: Bearer sk-proj-abcdef123456 and x-api-key: rawkey987654"
        )
        red = redact_secrets(msg, api_key="custom-secret-token")
        self.assertNotIn("u:p@", red)
        self.assertNotIn("topsecret123", red)
        self.assertNotIn("sk-proj-abcdef123456", red)
        self.assertNotIn("rawkey987654", red)
        self.assertIn("***REDACTED***", red)
    def test_journal_redaction_preserves_legitimate_conversation_and_code(self) -> None:
        api_key = "sk-live-very-secret-key-9999"
        messages = [
            {"role": "system", "content": "You are LAPO orchestrating a Python project."},
            {
                "role": "user",
                "content": (
                    "Implement client.py with default key strata-local and fix error: "
                    f"Authorization: Bearer {api_key} at https://u:pw@api.vendor.com/v1?api_key=abc12345"
                ),
            },
            {"role": "assistant", "content": "def hello(): return 'ordinary code preserved'"},
        ]
        cleaned = redact_credentials_for_journal(messages, api_key=api_key)
        self.assertEqual(cleaned[0]["content"], messages[0]["content"])
        self.assertEqual(cleaned[2]["content"], messages[2]["content"])
        # Default placeholder 'strata-local' is not corrupted in user text
        self.assertIn("strata-local", cleaned[1]["content"])
        # Real credentials are redacted
        self.assertNotIn(api_key, cleaned[1]["content"])
        self.assertNotIn("u:pw@", cleaned[1]["content"])
        self.assertNotIn("abc12345", cleaned[1]["content"])
class TestProviderClassificationAndStrataGating(unittest.TestCase):
    def test_remote_https_never_probes_strata_endpoints(self) -> None:
        self.assertFalse(should_probe_strata_endpoints("https://api.openai.com/v1"))
        self.assertFalse(should_probe_strata_endpoints("https://openrouter.ai/api/v1", route_api_via_proxy=True))
        self.assertEqual(classify_provider_category("https://api.openai.com/v1", "openai_compatible"), "remote_openai_compatible")
    def test_local_and_private_lan_classification(self) -> None:
        self.assertTrue(should_probe_strata_endpoints("http://127.0.0.1:47831/v1"))
        self.assertTrue(should_probe_strata_endpoints("http://192.168.1.10:1234/v1"))
        self.assertEqual(classify_provider_category("http://127.0.0.1:1234/v1", "lm_studio"), "local_openai_compatible")
        self.assertEqual(classify_provider_category("http://127.0.0.1:47831/v1", "strata"), "strata")
class TestEndpointHttpClassificationAndRetryAfter(unittest.TestCase):
    def test_models_404_distinct_from_chat_completions_404(self) -> None:
        m_err = classify_endpoint_http_error("/v1/models", 404, "Not Found")
        c_err = classify_endpoint_http_error("/v1/chat/completions", 404, "Model not found")
        self.assertEqual(m_err["category"], "models_endpoint_unsupported")
        self.assertFalse(m_err["retryable"])
        self.assertEqual(c_err["category"], "endpoint_or_model_not_found")
        self.assertFalse(c_err["retryable"])
    def test_auth_and_rate_limit_classification(self) -> None:
        self.assertEqual(classify_endpoint_http_error("/v1/chat/completions", 401)["category"], "auth_rejected")
        self.assertFalse(classify_endpoint_http_error("/v1/chat/completions", 401)["retryable"])
        self.assertEqual(classify_endpoint_http_error("/v1/chat/completions", 403)["category"], "permission_denied")
        self.assertFalse(classify_endpoint_http_error("/v1/chat/completions", 403)["retryable"])
        rl = classify_endpoint_http_error("/v1/chat/completions", 429)
        self.assertEqual(rl["category"], "rate_limited")
        self.assertTrue(rl["retryable"])
    def test_retry_after_seconds_and_http_date(self) -> None:
        self.assertEqual(parse_retry_after_seconds({"Retry-After": "7"}), 7.0)
        self.assertEqual(parse_retry_after_seconds({"retry-after": "500"}, max_s=60.0), 60.0)
        self.assertEqual(parse_retry_after_seconds({}, default_s=15.0), 15.0)
        future_dt = datetime.now(timezone.utc) + timedelta(seconds=12)
        parsed = parse_retry_after_seconds({"Retry-After": format_datetime(future_dt, usegmt=True)}, max_s=60.0)
        self.assertIsNotNone(parsed)
        self.assertGreaterEqual(parsed, 5.0)
        self.assertLessEqual(parsed, 15.0)
class TestNarrowOptionalParamRejectionDetector(unittest.TestCase):
    def test_detects_specific_rejected_optional_params(self) -> None:
        self.assertEqual(
            detect_rejected_optional_param(400, "Unknown field: stream_options", sent_payload_keys={"stream_options"}),
            "stream_options",
        )
        self.assertEqual(
            detect_rejected_optional_param(400, "Unsupported parameter: 'seed' is not allowed", sent_payload_keys={"seed"}),
            "seed",
        )
        self.assertEqual(
            detect_rejected_optional_param(
                422,
                "Extra inputs are not permitted: reasoning_effort",
                sent_payload_keys={"reasoning_effort"},
            ),
            "reasoning_effort",
        )
        self.assertEqual(
            detect_rejected_optional_param(
                400,
                "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.",
                sent_payload_keys={"max_tokens"},
            ),
            "max_tokens_to_max_completion_tokens",
        )
    def test_tools_fallback_only_in_auto_mode_when_text_tools_supported(self) -> None:
        err = "This model does not support tools / function calling."
        self.assertEqual(
            detect_rejected_optional_param(
                400, err, sent_payload_keys={"tools", "tool_choice"}, tool_protocol="auto", text_tools_supported=True
            ),
            "tools_auto_fallback",
        )
        # Never fall back when strict native mode is configured
        self.assertIsNone(
            detect_rejected_optional_param(
                400, err, sent_payload_keys={"tools", "tool_choice"}, tool_protocol="native", text_tools_supported=True
            )
        )
        # Never fall back if text tools are not supported
        self.assertIsNone(
            detect_rejected_optional_param(
                400, err, sent_payload_keys={"tools", "tool_choice"}, tool_protocol="auto", text_tools_supported=False
            )
        )
    def test_unrelated_error_never_triggers_false_retry(self) -> None:
        self.assertIsNone(
            detect_rejected_optional_param(
                400,
                "Prompt context length exceeded while processing seed dataset",
                sent_payload_keys={"seed", "max_tokens"},
            )
        )
if __name__ == "__main__":
    unittest.main()
