"""Deterministic mock OpenAI-compatible HTTP server tests for v1.4.9 Step 1.2:
- Strata leakage isolation on remote HTTPS & LM Studio/non-Strata local servers
- Endpoint-aware HTTP error classification (401/403/404/405 fail-fast vs /models 404)
- HTTP 429 Retry-After handling without Strata recovery probes
- Narrow 400/422 optional-parameter compatibility retries (seed, reasoning_effort,
  max_tokens->max_completion_tokens, stream_options, tools auto fallback vs native strict)
- Read-only diagnose_endpoint() distinguishing detected vs verified vs not_tested
"""
from __future__ import annotations
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
from unittest.mock import patch
from lapo.adapters.strata_adapter import NonRetryableAPIError, StrataAdapter
from lapo.config import RuntimeConfig
from lapo.models import (
    CAPABILITY_METHOD_DETECTED,
    CAPABILITY_METHOD_NOT_TESTED,
    CAPABILITY_METHOD_RUNTIME_REJECTED,
    CAPABILITY_METHOD_VERIFIED,
    CAPABILITY_SUPPORTED,
    CAPABILITY_UNKNOWN,
    CAPABILITY_UNSUPPORTED,
)
class _ConfigurableMockServer:
    def __init__(self, handler_fn: Callable[[str, str, Dict[str, Any], Dict[str, str]], Tuple[int, Dict[str, str], bytes]]) -> None:
        self.handler_fn = handler_fn
        self.requests: List[Tuple[str, str, Dict[str, Any]]] = []
        server_ref = self
        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass
            def _dispatch(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                body: Dict[str, Any] = {}
                if raw:
                    try:
                        body = json.loads(raw.decode("utf-8"))
                    except Exception:
                        body = {}
                server_ref.requests.append((method, self.path, body))
                status, headers, payload = server_ref.handler_fn(method, self.path, body, dict(self.headers))
                self.send_response(status)
                for hk, hv in headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(payload)
            def do_GET(self) -> None:
                self._dispatch("GET")
            def do_POST(self) -> None:
                self._dispatch("POST")
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)
def _json_resp(obj: Any, status: int = 200, extra_headers: Dict[str, str] | None = None) -> Tuple[int, Dict[str, str], bytes]:
    hdrs = {"Content-Type": "application/json"}
    if extra_headers:
        hdrs.update(extra_headers)
    return status, hdrs, json.dumps(obj).encode("utf-8")
class TestHttpErrorsAndCompatibilityRetries(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
    def tearDown(self) -> None:
        self._tmp.cleanup()
    def _make_adapter(self, base_url: str, **overrides: Any) -> StrataAdapter:
        cfg_kw: Dict[str, Any] = {
            "workspace_dir": self.ws,
            "api_base_url": base_url,
            "api_key": "sk-test-secret-key-12345",
            "model_name": "test-model",
            "max_api_retries": 4,
            "retry_backoff_s": 0,
        }
        cfg_kw.update(overrides)
        return StrataAdapter(RuntimeConfig(**cfg_kw))
    def test_auth_401_and_403_and_chat_404_fail_fast_without_retries_or_strata_probes(self) -> None:
        for code, expected_cat in ((401, "auth_rejected"), (403, "permission_denied"), (404, "endpoint_or_model_not_found")):
            def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str], c: int = code) -> Tuple[int, Dict[str, str], bytes]:
                return _json_resp({"error": {"message": f"Denied with key sk-test-secret-key-12345 (HTTP {c})"}}, status=c)
            srv = _ConfigurableMockServer(_handle)
            try:
                adp = self._make_adapter(srv.base_url)
                with self.assertRaises(NonRetryableAPIError) as ctx:
                    adp.chat_completion([{"role": "user", "content": "hi"}], max_tokens=32, stream=False)
                self.assertIn(expected_cat, str(ctx.exception))
                self.assertNotIn("sk-test-secret-key-12345", str(ctx.exception))
                self.assertEqual(adp.last_error_category, expected_cat)
                # Exactly 1 POST to /v1/chat/completions; zero /status or /models retries
                self.assertEqual([(m, p) for m, p, _ in srv.requests], [("POST", "/v1/chat/completions")])
            finally:
                srv.close()
    def test_429_respects_retry_after_and_skips_strata_probes(self) -> None:
        calls = {"n": 0}
        def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
            calls["n"] += 1
            if calls["n"] == 1:
                return _json_resp({"error": {"message": "Rate limit exceeded"}}, status=429, extra_headers={"Retry-After": "0.05"})
            return _json_resp({
                "choices": [{"message": {"role": "assistant", "content": "recovered"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
            })
        srv = _ConfigurableMockServer(_handle)
        try:
            adp = self._make_adapter(srv.base_url, retry_backoff_s=30)
            res = adp.chat_completion([{"role": "user", "content": "hi"}], max_tokens=32, stream=False)
            self.assertEqual(res.message["content"], "recovered")
            self.assertEqual(res.retries_used, 1)
            # Only the two /v1/chat/completions calls — zero /status or /models calls!
            self.assertEqual(
                [(m, p) for m, p, _ in srv.requests],
                [("POST", "/v1/chat/completions"), ("POST", "/v1/chat/completions")],
            )
        finally:
            srv.close()
    def test_models_404_does_not_mark_chat_completions_unsupported(self) -> None:
        def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_resp({"error": "Not found"}, status=404)
            if path == "/v1/chat/completions":
                return _json_resp({
                    "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                })
            return _json_resp({"error": "Not found"}, status=404)
        srv = _ConfigurableMockServer(_handle)
        try:
            adp = self._make_adapter(srv.base_url)
            insp = adp.inspect_server()
            self.assertTrue(insp.reachable)
            self.assertTrue(insp.api_ready)
            self.assertEqual(insp.capabilities.get_capability("models_endpoint"), CAPABILITY_UNSUPPORTED)
            self.assertEqual(insp.capabilities.get_capability("chat_completions"), CAPABILITY_UNKNOWN)
            self.assertEqual(insp.capabilities.get_capability_method("chat_completions"), CAPABILITY_METHOD_NOT_TESTED)
            # Live chat completion succeeds and upgrades chat_completions to verified
            res = adp.chat_completion([{"role": "user", "content": "ping"}], max_tokens=16, stream=False)
            self.assertEqual(res.message["content"], "ok")
            self.assertEqual(adp.capabilities.get_capability("chat_completions"), CAPABILITY_SUPPORTED)
            self.assertEqual(adp.capabilities.get_capability_method("chat_completions"), CAPABILITY_METHOD_VERIFIED)
        finally:
            srv.close()
    def test_narrow_compat_retries_seed_reasoning_effort_max_completion_tokens(self) -> None:
        def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
            if "seed" in body:
                return _json_resp({"error": {"message": "Unsupported parameter: 'seed' is not allowed"}}, status=400)
            if "reasoning_effort" in body:
                return _json_resp({"error": {"message": "Extra inputs are not permitted: reasoning_effort"}}, status=422)
            if "max_tokens" in body:
                return _json_resp(
                    {"error": {"message": "Unsupported parameter: 'max_tokens' is not supported. Use 'max_completion_tokens' instead."}},
                    status=400,
                )
            return _json_resp({
                "choices": [{"message": {"role": "assistant", "content": "compat ok"}, "finish_reason": "stop"}],
            })
        srv = _ConfigurableMockServer(_handle)
        try:
            adp = self._make_adapter(srv.base_url, seed=42)
            adp.capabilities.set_capability("reasoning_effort", CAPABILITY_SUPPORTED, "test")
            res = adp.chat_completion(
                [{"role": "user", "content": "hi"}],
                max_tokens=64,
                stream=False,
                reasoning_effort="high",
            )
            self.assertEqual(res.message["content"], "compat ok")
            final_body = srv.requests[-1][2]
            self.assertNotIn("seed", final_body)
            self.assertNotIn("reasoning_effort", final_body)
            self.assertNotIn("max_tokens", final_body)
            self.assertEqual(final_body.get("max_completion_tokens"), 64)
            self.assertEqual(adp.capabilities.get_capability("seed"), CAPABILITY_UNSUPPORTED)
            self.assertEqual(adp.capabilities.get_capability_method("seed"), CAPABILITY_METHOD_RUNTIME_REJECTED)
            self.assertEqual(adp.capabilities.get_capability("reasoning_effort"), CAPABILITY_UNSUPPORTED)
        finally:
            srv.close()
    def test_tools_fallback_respects_auto_vs_native_and_text_support_flag(self) -> None:
        def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
            if "tools" in body:
                return _json_resp({"error": {"message": "This model does not support tools / function calling."}}, status=400)
            return _json_resp({
                "choices": [{"message": {"role": "assistant", "content": "text fallback ok"}, "finish_reason": "stop"}],
            })
        sample_tools = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]
        srv = _ConfigurableMockServer(_handle)
        try:
            # 1) auto + text tools supported -> falls back cleanly
            adp_auto = self._make_adapter(srv.base_url, tool_protocol="auto")
            res = adp_auto.chat_completion(
                [{"role": "user", "content": "hi"}],
                max_tokens=32,
                tools_schema=sample_tools,
                stream=False,
                allow_text_tool_fallback=True,
            )
            self.assertEqual(res.message["content"], "text fallback ok")
            self.assertEqual(adp_auto.capabilities.get_capability("tool_calls"), CAPABILITY_UNSUPPORTED)
            # 2) auto + text tools NOT supported -> fails strictly (no silent fallback)
            adp_no_text = self._make_adapter(srv.base_url, tool_protocol="auto")
            with self.assertRaises(NonRetryableAPIError):
                adp_no_text.chat_completion(
                    [{"role": "user", "content": "hi"}],
                    max_tokens=32,
                    tools_schema=sample_tools,
                    stream=False,
                    allow_text_tool_fallback=False,
                )
            # 3) native -> fails strictly (never falls back)
            adp_native = self._make_adapter(srv.base_url, tool_protocol="native")
            with self.assertRaises(NonRetryableAPIError):
                adp_native.chat_completion(
                    [{"role": "user", "content": "hi"}],
                    max_tokens=32,
                    tools_schema=sample_tools,
                    stream=False,
                )
        finally:
            srv.close()
class TestStrataIsolationAndDiagnostics(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
    def tearDown(self) -> None:
        self._tmp.cleanup()
    def test_lm_studio_local_server_not_polluted_by_strata_cli_or_classified_as_strata(self) -> None:
        def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_resp({
                    "object": "list",
                    "data": [{"id": "qwen2.5-coder-7b", "object": "model", "owned_by": "organization_owner"}],
                })
            return _json_resp({"error": "Not found"}, status=404)
        srv = _ConfigurableMockServer(_handle)
        try:
            cfg = RuntimeConfig(workspace_dir=self.ws, api_base_url=srv.base_url, model_name="qwen2.5-coder-7b")
            adp = StrataAdapter(cfg)
            with patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value="C:/fake/strata.exe"), \
                 patch.object(adp, "_query_strata_cli_installed_models", side_effect=AssertionError("Strata CLI must not run for LM Studio")):
                models, err = adp.discover_models()
                self.assertIsNone(err)
                self.assertEqual([m.id for m in models], ["qwen2.5-coder-7b"])
                insp = adp.inspect_server()
                self.assertTrue(insp.reachable)
                self.assertEqual(insp.capabilities.provider, "lm_studio")
                self.assertEqual(insp.server_metadata["provider_category"], "local_openai_compatible")
                # Zero /props, /slots, /status, /metrics, /tokenize calls sent to LM Studio
                self.assertEqual([(m, p) for m, p, _ in srv.requests], [("GET", "/v1/models"), ("GET", "/v1/models")])
        finally:
            srv.close()
    def test_remote_endpoint_never_probes_strata_endpoints_or_cli_or_unload(self) -> None:
        cfg = RuntimeConfig(
            workspace_dir=self.ws,
            api_base_url="https://api.example.com/v1?api_key=should-be-stripped",
            api_key="sk-cloud-secret-999",
            model_name="gpt-4o-mini",
        )
        adp = StrataAdapter(cfg)
        class _FakeResp:
            status_code = 200
            headers = {"Content-Type": "application/json"}
            content = json.dumps({"data": [{"id": "gpt-4o-mini", "owned_by": "openai"}]}).encode("utf-8")
        called_urls: List[str] = []
        def _fake_get(url: str, **kwargs: Any) -> _FakeResp:
            called_urls.append(url)
            return _FakeResp()
        with patch("lapo.adapters.strata_adapter.requests.get", side_effect=_fake_get), \
             patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value="C:/fake/strata.exe"):
            insp = adp.inspect_server()
            self.assertTrue(insp.reachable)
            self.assertEqual(insp.server_metadata["provider_category"], "remote_openai_compatible")
            self.assertNotIn("should-be-stripped", insp.server_metadata["sanitized_endpoint"])
            # Only /models was queried; zero /props, /slots, /status, /metrics
            self.assertEqual(len(called_urls), 1)
            self.assertTrue(called_urls[0].endswith("/models"))
            # Unload is cleanly rejected as not applicable without HTTP/CLI calls
            ok, msg = adp.unload_model()
            self.assertFalse(ok)
            self.assertIn("not applicable", msg.lower())
    def test_diagnose_endpoint_distinguishes_detected_vs_verified_and_is_read_only(self) -> None:
        def _handle(method: str, path: str, body: Dict[str, Any], hdrs: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_resp({"data": [{"id": "demo-model", "owned_by": "lmstudio"}]})
            if path == "/v1/chat/completions":
                sse = (
                    'data: {"choices":[{"delta":{"content":"OK"},"finish_reason":null}]}\n\n'
                    'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                    'data: [DONE]\n\n'
                ).encode("utf-8")
                return 200, {"Content-Type": "text/event-stream"}, sse
            return _json_resp({"error": "Not found"}, status=404)
        srv = _ConfigurableMockServer(_handle)
        try:
            cfg = RuntimeConfig(workspace_dir=self.ws, api_base_url=srv.base_url, model_name="demo-model")
            adp = StrataAdapter(cfg)
            before_files = sorted(p.name for p in self.ws.iterdir())
            # 1) Default read-only diagnostic does NOT run live chat probe
            d1 = adp.diagnose_endpoint(run_live_probe=False)
            self.assertTrue(d1.reachable)
            self.assertEqual(d1.auth_status, "ok")
            self.assertEqual(d1.models_endpoint_status, "available")
            self.assertEqual(d1.selected_model_status, "found")
            self.assertEqual(d1.chat_completions_status, "not_tested")
            self.assertEqual(d1.streaming_status, "not_tested")
            self.assertFalse(d1.live_probe_executed)
            self.assertEqual(d1.capability_methods.get("chat_completions"), CAPABILITY_METHOD_DETECTED)
            # 2) Explicit opt-in live probe verifies chat_completions & streaming
            d2 = adp.diagnose_endpoint(run_live_probe=True)
            self.assertTrue(d2.live_probe_executed)
            self.assertEqual(d2.chat_completions_status, "verified")
            self.assertEqual(d2.streaming_status, "verified")
            self.assertEqual(d2.capability_methods.get("chat_completions"), CAPABILITY_METHOD_VERIFIED)
            self.assertEqual(d2.capability_methods.get("streaming"), CAPABILITY_METHOD_VERIFIED)
            # Zero workspace side effects
            self.assertEqual(sorted(p.name for p in self.ws.iterdir()), before_files)
        finally:
            srv.close()
if __name__ == "__main__":
    unittest.main()
