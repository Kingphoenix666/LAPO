"""Deterministic mock OpenAI-compatible SSE & non-streaming tests for v1.4.9 Step 1.3:
- Standard SSE streaming & non-streaming (including missing usage)
- Split multi-byte UTF-8 SSE chunks across raw TCP writes
- Fragmented tool-call arguments & multiple independent tool calls (with index, missing index,
  and reused index=0 with distinct IDs)
- Dict-typed tool-call arguments (streaming, non-streaming, and turn_executor)
- Mid-stream error payloads, truncated streams without [DONE]/finish_reason, malformed streams
- Mislabeled Content-Type SSE fallback, non-streaming HTTP 200 error/empty-choices handling
- Mid-stream request cancellation via stop_event
"""
from __future__ import annotations
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
from lapo.adapters.strata_adapter import NonRetryableAPIError, StrataAdapter
from lapo.config import RuntimeConfig
from lapo.core.turn_executor import handle_tool_turn
from lapo.events import EventBus
class _RawStreamMockServer:
    def __init__(self, handler_fn: Callable[[BaseHTTPRequestHandler, Dict[str, Any]], None]) -> None:
        self.handler_fn = handler_fn
        self.call_count = 0
        server_ref = self
        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, format: str, *args: Any) -> None:
                pass
            def do_GET(self) -> None:
                _send_json(self, {"data": [{"id": "demo-model"}]})
            def do_POST(self) -> None:
                server_ref.call_count += 1
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else {}
                server_ref.handler_fn(self, body)
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)
def _send_sse(handler: BaseHTTPRequestHandler, chunks: List[bytes], content_type: str = "text/event-stream", delay_s: float = 0.0) -> None:
    payload = b"".join(chunks)
    handler.send_response(200)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    for ch in chunks:
        handler.wfile.write(ch)
        handler.wfile.flush()
        if delay_s > 0:
            time.sleep(delay_s)
def _send_json(handler: BaseHTTPRequestHandler, obj: Any, status: int = 200) -> None:
    raw = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)
class TestSSEAndNonStreamingHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
    def tearDown(self) -> None:
        self._tmp.cleanup()
    def _adapter(self, base_url: str, **overrides: Any) -> StrataAdapter:
        kw: Dict[str, Any] = {
            "workspace_dir": self.ws,
            "api_base_url": base_url,
            "api_key": "sk-secret-sse-test-9999",
            "model_name": "demo-model",
            "max_api_retries": 2,
            "retry_backoff_s": 0,
        }
        kw.update(overrides)
        return StrataAdapter(RuntimeConfig(**kw), EventBus())
    def test_utf8_multibyte_split_across_raw_sse_chunks(self) -> None:
        persian_text = "سلام محسن 🚀 کد آماده است"
        line_bytes = (
            'data: ' + json.dumps({"choices": [{"delta": {"content": persian_text}, "finish_reason": None}]}, ensure_ascii=False) + "\n\n"
        ).encode("utf-8")
        split_at = line_bytes.index("سلام".encode("utf-8")) + 1
        chunks = [
            line_bytes[:split_at],
            line_bytes[split_at:],
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n',
            b"data: [DONE]\n\n",
        ]
        srv = _RawStreamMockServer(lambda h, b: _send_sse(h, chunks))
        try:
            res = self._adapter(srv.base_url).chat_completion([{"role": "user", "content": "hi"}], max_tokens=64, stream=True)
            self.assertEqual(res.message["content"], persian_text)
            self.assertEqual(res.finish_reason, "stop")
            self.assertEqual(res.usage, {})
        finally:
            srv.close()
    def test_multiple_tool_calls_without_index_and_with_reused_index_preserve_identity(self) -> None:
        events_no_index = [
            {"choices": [{"delta": {"tool_calls": [{"id": "call_A", "function": {"name": "read_", "arguments": "{\"path\":"}}]}}]},
            {"choices": [{"delta": {"tool_calls": [{"function": {"name": "file", "arguments": "\"a.py\"}"}}]}}]},
            {"choices": [{"delta": {"tool_calls": [{"id": "call_B", "function": {"name": "write_file", "arguments": {"path": "b.py", "content": "ok"}}}]}}]},
            {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
        ]
        chunks_a = [f"data: {json.dumps(ev)}\n\n".encode("utf-8") for ev in events_no_index] + [b"data: [DONE]\n\n"]
        srv_a = _RawStreamMockServer(lambda h, b: _send_sse(h, chunks_a))
        try:
            res = self._adapter(srv_a.base_url).chat_completion([{"role": "user", "content": "tools"}], max_tokens=64, stream=True)
            tcs = res.message.get("tool_calls") or []
            self.assertEqual(len(tcs), 2)
            self.assertEqual(tcs[0]["id"], "call_A")
            self.assertEqual(tcs[0]["function"]["name"], "read_file")
            self.assertEqual(json.loads(tcs[0]["function"]["arguments"]), {"path": "a.py"})
            self.assertEqual(tcs[1]["id"], "call_B")
            self.assertEqual(tcs[1]["function"]["name"], "write_file")
            self.assertEqual(json.loads(tcs[1]["function"]["arguments"]), {"path": "b.py", "content": "ok"})
        finally:
            srv_a.close()
        events_reused_idx = [
            {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "id_1", "function": {"name": "list_files", "arguments": "{}"}}]}}]},
            {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "id_2", "function": {"name": "run_checks", "arguments": "{}"}}]}}]},
            {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
        ]
        chunks_b = [f"data: {json.dumps(ev)}\n\n".encode("utf-8") for ev in events_reused_idx] + [b"data: [DONE]\n\n"]
        srv_b = _RawStreamMockServer(lambda h, b: _send_sse(h, chunks_b))
        try:
            res = self._adapter(srv_b.base_url).chat_completion([{"role": "user", "content": "tools"}], max_tokens=64, stream=True)
            tcs = res.message.get("tool_calls") or []
            self.assertEqual([t["id"] for t in tcs], ["id_1", "id_2"])
            self.assertEqual([t["function"]["name"] for t in tcs], ["list_files", "run_checks"])
        finally:
            srv_b.close()
    def test_mid_stream_error_not_treated_as_empty_stop(self) -> None:
        chunks_auth = [
            b'data: {"error":{"code":401,"type":"authentication_error","message":"Bad key sk-secret-sse-test-9999"}}\n\n',
        ]
        srv = _RawStreamMockServer(lambda h, b: _send_sse(h, chunks_auth))
        try:
            with self.assertRaises(NonRetryableAPIError) as ctx:
                self._adapter(srv.base_url).chat_completion([{"role": "user", "content": "hi"}], max_tokens=32, stream=True)
            self.assertNotIn("sk-secret-sse-test-9999", str(ctx.exception))
            self.assertEqual(srv.call_count, 1)
        finally:
            srv.close()
    def test_truncated_sse_stream_retries_and_recovers(self) -> None:
        state = {"n": 0}
        def _handle(h: BaseHTTPRequestHandler, body: Dict[str, Any]) -> None:
            state["n"] += 1
            if state["n"] == 1:
                _send_sse(h, [b'data: {"choices":[{"delta":{"content":"partial only"}}]}\n\n'])
            else:
                _send_sse(
                    h,
                    [
                        b'data: {"choices":[{"delta":{"content":"complete answer"},"finish_reason":null}]}\n\n',
                        b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n',
                        b"data: [DONE]\n\n",
                    ],
                )
        srv = _RawStreamMockServer(_handle)
        try:
            res = self._adapter(srv.base_url).chat_completion([{"role": "user", "content": "hi"}], max_tokens=64, stream=True)
            self.assertEqual(res.message["content"], "complete answer")
            self.assertEqual(res.retries_used, 1)
        finally:
            srv.close()
    def test_malformed_sse_stream_raises_after_retries(self) -> None:
        srv = _RawStreamMockServer(lambda h, b: _send_sse(h, [b"data: {broken json\n\n"]))
        try:
            with self.assertRaises(RuntimeError):
                self._adapter(srv.base_url, max_api_retries=1).chat_completion(
                    [{"role": "user", "content": "hi"}], max_tokens=32, stream=True
                )
        finally:
            srv.close()
    def test_mislabeled_content_type_sse_and_non_streaming_dict_args_and_errors(self) -> None:
        chunks = [
            b'data: {"choices":[{"delta":{"content":"rescued sse"},"finish_reason":"stop"}]}\n\n',
            b"data: [DONE]\n\n",
        ]
        srv_sse = _RawStreamMockServer(lambda h, b: _send_sse(h, chunks, content_type="text/plain"))
        try:
            res = self._adapter(srv_sse.base_url).chat_completion([{"role": "user", "content": "hi"}], max_tokens=32, stream=True)
            self.assertEqual(res.message["content"], "rescued sse")
        finally:
            srv_sse.close()
        srv_dict = _RawStreamMockServer(
            lambda h, b: _send_json(
                h,
                {
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {"id": "tc1", "type": "function", "function": {"name": "read_file", "arguments": {"path": "x.py"}}}
                                ],
                            },
                        }
                    ]
                },
            )
        )
        try:
            res = self._adapter(srv_dict.base_url).chat_completion([{"role": "user", "content": "hi"}], max_tokens=32, stream=False)
            self.assertEqual(json.loads(res.message["tool_calls"][0]["function"]["arguments"]), {"path": "x.py"})
        finally:
            srv_dict.close()
        srv_err = _RawStreamMockServer(
            lambda h, b: _send_json(h, {"error": {"code": 400, "message": "Invalid model payload"}}, status=200)
        )
        try:
            with self.assertRaises(NonRetryableAPIError):
                self._adapter(srv_err.base_url).chat_completion([{"role": "user", "content": "hi"}], max_tokens=32, stream=False)
        finally:
            srv_err.close()
    def test_mid_stream_cancellation_via_stop_event(self) -> None:
        stop_ev = threading.Event()
        chunks = [
            b'data: {"choices":[{"delta":{"content":"part1"},"finish_reason":null}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"part2"},"finish_reason":null}]}\n\n',
            b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n',
            b"data: [DONE]\n\n",
        ]
        def _trigger_stop() -> None:
            time.sleep(0.08)
            stop_ev.set()
        srv = _RawStreamMockServer(lambda h, b: _send_sse(h, chunks, delay_s=0.06))
        t = threading.Thread(target=_trigger_stop, daemon=True)
        t.start()
        try:
            res = self._adapter(srv.base_url).chat_completion(
                [{"role": "user", "content": "hi"}],
                max_tokens=32,
                stream=True,
                stop_event=stop_ev,
            )
            self.assertTrue(res.was_stopped)
        finally:
            t.join(timeout=1.0)
            srv.close()
    def test_turn_executor_handles_dict_typed_arguments_directly(self) -> None:
        executed: List[Tuple[str, Dict[str, Any]]] = []
        class _FakeTools:
            def execute(self, name: str, args: Dict[str, Any]) -> str:
                executed.append((name, args))
                return json.dumps({"ok": True})
        class _FakeLedger:
            def record_tool_calls(self, n: int) -> None:
                pass
            def record_history_compaction_savings(self, n: int) -> None:
                pass
        class _FakeOrch:
            def __init__(self) -> None:
                self._messages: List[Dict[str, Any]] = []
                self.tools = _FakeTools()
                self.usage_ledger = _FakeLedger()
                self.events = EventBus()
                self._project_finished = False
                self._phase_transitioned_this_turn = False
                self._turn_attached_images: List[Any] = []
                self.config = RuntimeConfig(workspace_dir=Path(tempfile.gettempdir()))
                class _FakePhase:
                    id = 1
                    name = "Phase 1"
                    created_or_modified_files: List[str] = []
                class _FakePM:
                    def get_active_phase(self) -> Any:
                        return _FakePhase()
                self.phase_manager = _FakePM()
            def _record_edit_and_check_thrashing(self, *args: Any, **kwargs: Any) -> Any:
                return None
            def _update_read_probe_stall(self, *args: Any, **kwargs: Any) -> Tuple[int, bool, Any]:
                return 0, False, None
        orch = _FakeOrch()
        handle_tool_turn(
            orch,
            native_tool_calls=[
                {"id": "call_dict_1", "function": {"name": "list_files", "arguments": {"path": "."}}}
            ],
            text_tool_calls=[],
            inline_written=[],
            inline_errors=[],
            wrote_or_tested=False,
            consecutive_json_errors=0,
            file_edit_streak={},
            read_probe_streak=0,
            checks_passed_idle=0,
        )
        self.assertEqual(executed, [("list_files", {"path": "."})])
if __name__ == "__main__":
    unittest.main()
