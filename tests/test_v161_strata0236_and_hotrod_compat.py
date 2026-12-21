"""Regression & compatibility tests for LAPO 1.6.1:
Official Strata v0.2.36 (Engine 0.1.84 / Control 0.1.87) and Strata-HotRod (quad.v3.1)
telemetry normalization, request ordering (F-01), live/slot aliases (F-02),
fail-closed HotRod engine-family discovery (F-03), Strata v0.2.35+ streaming
reasoning + tool-call & min_p=0 handling (F-04), and component version provenance (F-05).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from requests.structures import CaseInsensitiveDict

from lapo.adapters.strata_adapter import StrataAdapter
from lapo.adapters.strata_capabilities import normalize_strata_metrics
from lapo.config import RuntimeConfig
from lapo.events import EventBus
from lapo.models import CAPABILITY_UNKNOWN


class _FakeHttpResp:
    def __init__(
        self,
        status_code: int = 200,
        *,
        json_body=None,
        lines=None,
        content: bytes = b"",
        content_type: str | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_body = json_body
        self._lines = list(lines or [])
        if not content and json_body is not None:
            content = json.dumps(json_body).encode("utf-8")
        elif not content and self._lines:
            content = "\n".join(
                item if isinstance(item, str) else item.decode("utf-8", errors="replace")
                for item in self._lines
            ).encode("utf-8")
        self.content = content
        self.encoding = "utf-8"
        self.text = content.decode("utf-8", errors="replace") if content else ""
        ctype = content_type or ("text/event-stream" if lines is not None else "application/json")
        self.headers = CaseInsensitiveDict({"Content-Type": ctype})
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._json_body

    def iter_lines(self, decode_unicode: bool = False):
        for item in self._lines:
            yield item if decode_unicode else (item.encode("utf-8") if isinstance(item, str) else item)

    def close(self) -> None:
        self.closed = True


class TestV161Strata0236AndHotRodCompat(unittest.TestCase):
    # ------------------------------------------------------------------
    # F-01: Newest request selection & Strata 0.2.36 / HotRod ordering
    # ------------------------------------------------------------------
    def test_f01_hotrod_newest_first_requests_and_privacy(self) -> None:
        hotrod_payload = {
            "engine": {"model": "qwen4-35b-a3b", "version": "0.1.84-hotrod"},
            "totals": {"requests": 3, "prompt_tokens": 900, "output_tokens": 180},
            # HotRod Service.metrics() returns hist[::-1] (index 0 is newest)
            "requests": [
                {
                    "id": "req_newest",
                    "time": 1797839900.5,
                    "duration_ms": 820.0,
                    "hit_rate": 0.94,
                    "decode_tok_s": 36.4,
                    "prompt_tokens": 400,
                    "output_tokens": 90,
                    "status": "stop",
                    "prompt": "SECRET_PROMPT_NEWEST",
                    "output": "SECRET_OUTPUT_NEWEST",
                    "reasoning": "SECRET_REASONING_NEWEST",
                    "authorization": "Bearer SECRET_KEY_123",
                },
                {
                    "id": "req_middle",
                    "time": 1797839800.0,
                    "duration_ms": 1100.0,
                    "hit_rate": 0.72,
                    "decode_tok_s": 24.1,
                    "prompt_tokens": 300,
                    "output_tokens": 60,
                    "status": "stop",
                },
                {
                    "id": "req_oldest",
                    "time": 1797839700.0,
                    "duration_ms": 2100.0,
                    "hit_rate": 0.41,
                    "decode_tok_s": 12.5,
                    "prompt_tokens": 200,
                    "output_tokens": 30,
                    "status": "length",
                },
            ],
        }
        norm = normalize_strata_metrics(hotrod_payload)
        assert norm is not None
        rs = norm["request_summary"]
        self.assertEqual(rs["count"], 3)
        self.assertEqual(rs["latest_hit_rate"], 0.94)
        self.assertEqual(rs["latest_decode_tok_s"], 36.4)
        self.assertEqual(rs["latest_duration_ms"], 820.0)
        self.assertEqual(rs["latest_prompt_tokens"], 400)
        self.assertEqual(rs["latest_output_tokens"], 90)
        self.assertEqual(rs["latest_status"], "stop")

        serialized = json.dumps(norm)
        for secret in ("SECRET_PROMPT_NEWEST", "SECRET_OUTPUT_NEWEST", "SECRET_REASONING_NEWEST", "SECRET_KEY_123"):
            self.assertNotIn(secret, serialized)

    def test_f01_official_strata_0236_newest_first_duration_s_and_finish(self) -> None:
        # Mirrors live Strata v0.2.36 /api/native -> instances[i].metrics.requests
        strata_0236_payload = {
            "engine": {
                "model": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                "version": "0.1.84",
                "engine": "0.1.84",
                "max_context": 524288,
                "drafting": "dflash2",
                "kv": "int8",
            },
            "requests": [
                {
                    "id": "1cd3573ac322",
                    "time": 1797839744.1538396,
                    "duration_s": 1.1,
                    "finish": "stop",
                    "prompt_tokens": 29,
                    "output_tokens": 12,
                    "decode_tok_s": 23.3,
                    "hit_rate": 0.755,
                },
                {
                    "id": "middle_req",
                    "time": 1797839650.0,
                    "duration_s": 0.9,
                    "finish": "stop",
                    "prompt_tokens": 25,
                    "output_tokens": 8,
                    "decode_tok_s": 19.8,
                    "hit_rate": 0.62,
                },
                {
                    "id": "312e455312fa",
                    "time": 1797839608.3443928,
                    "duration_s": 0.8,
                    "finish": "length",
                    "prompt_tokens": 24,
                    "output_tokens": 1,
                    "decode_tok_s": None,
                    "hit_rate": 0.507,
                },
            ],
        }
        norm = normalize_strata_metrics(strata_0236_payload)
        assert norm is not None
        rs = norm["request_summary"]
        self.assertEqual(rs["count"], 3)
        self.assertEqual(rs["latest_hit_rate"], 0.755)
        self.assertEqual(rs["latest_decode_tok_s"], 23.3)
        self.assertEqual(rs["latest_duration_ms"], 1100.0)
        self.assertEqual(rs["latest_status"], "stop")
        self.assertEqual(rs["latest_prompt_tokens"], 29)
        self.assertEqual(rs["latest_output_tokens"], 12)

    def test_f01_oldest_first_timed_and_explicit_order_fallback(self) -> None:
        # Oldest-first list with ISO timestamps still selects newest via timestamp
        oldest_first_timed = {
            "requests": [
                {"created_at": "2026-12-20T10:00:00Z", "hit_rate": 0.40, "decode_tok_s": 15.0},
                {"created_at": "2026-12-20T10:05:00Z", "hit_rate": 0.88, "decode_tok_s": 28.5},
            ]
        }
        norm_timed = normalize_strata_metrics(oldest_first_timed)
        assert norm_timed is not None
        self.assertEqual(norm_timed["request_summary"]["latest_hit_rate"], 0.88)
        self.assertEqual(norm_timed["request_summary"]["latest_decode_tok_s"], 28.5)

        # Untimed list respects explicit request_order, defaulting to newest_first
        untimed = {
            "requests": [
                {"hit_rate": 0.91, "decode_tok_s": 33.0},
                {"hit_rate": 0.50, "decode_tok_s": 14.0},
            ]
        }
        norm_default = normalize_strata_metrics(untimed)
        norm_oldest = normalize_strata_metrics(untimed, request_order="oldest_first")
        assert norm_default is not None and norm_oldest is not None
        self.assertEqual(norm_default["request_summary"]["latest_hit_rate"], 0.91)
        self.assertEqual(norm_oldest["request_summary"]["latest_hit_rate"], 0.50)

    # ------------------------------------------------------------------
    # F-02: Strata 0.2.36 & HotRod live and slot field aliases
    # ------------------------------------------------------------------
    def test_f02_live_and_slot_aliases_preserve_semantics_and_omit_absent(self) -> None:
        payload = {
            "live": {
                "state": "generating",
                "phase": "decode",
                "queued": 2,
                "prompt_tokens": 4096,
                "prompt_read": 2048,
                "prompt_total": 4096,
                "reused": 1024,
                "generated": 64,
                "max_tokens": 2048,
                "elapsed_s": 2.45,
                "tok_s": 28.7,
                "tok_s_mean": 24.1,
                "prefill_tok_s_mean": 512.5,
                "parallel": 4,
                "running": 1,
                "waiting": 2,
                "outside_slots": 1,
                "admitting": 0,
                "slots": [
                    {
                        "slot": 0,
                        "state": "decoding",
                        "prompt_tokens": 4096,
                        "generated": 64,
                        "elapsed_s": 2.45,
                        "tok_s": 28.7,
                    },
                    {
                        "slot": 1,
                        "state": "idle",
                        "held_tokens": 1536,
                    },
                ],
            }
        }
        norm = normalize_strata_metrics(payload)
        assert norm is not None
        live = norm["live"]
        self.assertEqual(live["state"], "generating")
        self.assertEqual(live["phase"], "decode")
        self.assertEqual(live["queued_requests"], 2)
        self.assertEqual(live["prompt_tokens"], 4096)
        self.assertEqual(live["prompt_read_tokens"], 2048)
        self.assertEqual(live["prompt_total_tokens"], 4096)
        self.assertEqual(live["reused_tokens"], 1024)
        self.assertEqual(live["generated_tokens"], 64)
        # Instantaneous and average decode rates remain distinct
        self.assertEqual(live["decode_tok_s"], 28.7)
        self.assertEqual(live["decode_tok_s_mean"], 24.1)
        self.assertEqual(live["prefill_tok_s"], 512.5)
        self.assertEqual(live["parallel"], 4)
        self.assertEqual(live["running"], 1)
        self.assertEqual(live["waiting"], 2)
        self.assertEqual(live["outside_slots"], 1)
        self.assertEqual(live["admitting"], 0)
        # Absent fields are never fabricated as 0
        self.assertNotIn("kv_cache_usage_pct", live)
        self.assertNotIn("hit_rate", live)

        self.assertEqual(live["slots_count"], 2)
        self.assertEqual(live["active_slots"], 1)
        s0, s1 = live["slots"]
        self.assertEqual(s0["id"], 0)
        self.assertEqual(s0["generated_tokens"], 64)
        self.assertEqual(s0["tok_s"], 28.7)
        self.assertEqual(s0["elapsed_s"], 2.45)
        self.assertEqual(s1["id"], 1)
        self.assertEqual(s1["held_tokens"], 1536)
        self.assertIsNone(s1["generated_tokens"])

    # ------------------------------------------------------------------
    # F-03: HotRod without authoritative engine_family stays fail-closed
    # ------------------------------------------------------------------
    def test_f03_hotrod_without_family_metadata_keeps_unknown_capabilities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-35b-a3b-hotrod")
            adapter = StrataAdapter(cfg, EventBus())

            api_models = {
                "qwen4-35b-a3b-hotrod": {
                    "id": "qwen4-35b-a3b-hotrod",
                    "owned_by": "strata-hotrod",
                    "context_length": 262144,
                }
            }

            def fake_get_json(url: str, timeout: float = 8.0):
                if url.endswith("/props"):
                    return {
                        "default_generation_settings": {"n_ctx": 262144},
                        "total_slots": 2,
                        "model_alias": "qwen4-35b-a3b-hotrod",
                        "build_info": "strata-hotrod-quad.v3.1",
                    }
                return None

            with patch.object(adapter, "_safe_get_json", side_effect=fake_get_json), \
                 patch.object(adapter, "_query_api_models", return_value=(True, api_models, None)), \
                 patch.object(adapter, "count_tokens", return_value=(4, False)), \
                 patch.object(adapter, "_query_strata_cli_versions", return_value={"app": None, "control": None}), \
                 patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value=None):
                insp = adapter.inspect_server()

            self.assertTrue(insp.reachable)
            self.assertEqual(insp.detected_context_tokens, 262144)
            self.assertEqual(insp.capabilities.provider, "strata_hotrod")
            self.assertEqual(insp.capabilities.engine_family, "unknown")
            for cap in ("reasoning_effort", "reasoning_budget", "loop", "drafting", "vision"):
                self.assertEqual(insp.capabilities.get_capability(cap), CAPABILITY_UNKNOWN)

    # ------------------------------------------------------------------
    # F-04: Strata v0.2.35+ streaming tool-call after </think> & min_p=0
    # ------------------------------------------------------------------
    def test_f04_streaming_tool_call_after_think_and_min_p_zero(self) -> None:
        sse_lines = [
            'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"<thi"}}]}',
            'data: {"choices":[{"index":0,"delta":{"content":"nk>need to call ping</th"}}]}',
            'data: {"choices":[{"index":0,"delta":{"content":"ink>"}}]}',
            'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_0236","type":"function","function":{"name":"ping_tool","arguments":"{\\"tag\\":"}}]}}]}',
            'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"ok_0236\\"}"}}]},"finish_reason":"tool_calls"}]}',
            "data: [DONE]",
        ]
        captured_payloads = []

        def fake_post(url, **kwargs):
            captured_payloads.append(dict(kwargs.get("json") or {}))
            return _FakeHttpResp(200, lines=sse_lines)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(
                workspace_dir=Path(tmp),
                model_name="qwen4-35b-a3b-gsq-rco-iq3_xxs",
                sampling_overrides={"min_p": 0.0},
            )
            adapter = StrataAdapter(cfg, EventBus())
            adapter.capabilities.provider = "strata"
            adapter.capabilities.engine_family = "qwen4"
            adapter.capabilities.engine_version = "0.1.84"

            with patch("lapo.adapters.strata_adapter.requests.post", side_effect=fake_post):
                res = adapter.chat_completion(
                    messages=[{"role": "user", "content": "Call ping_tool"}],
                    max_tokens=512,
                    tools_schema=[
                        {
                            "type": "function",
                            "function": {
                                "name": "ping_tool",
                                "description": "Echo",
                                "parameters": {"type": "object", "properties": {"tag": {"type": "string"}}},
                            },
                        }
                    ],
                    stream=True,
                )

            self.assertEqual(res.finish_reason, "tool_calls")
            self.assertIn("need to call ping", res.message.get("reasoning_content") or "")
            self.assertEqual(len(res.message.get("tool_calls") or []), 1)
            self.assertEqual(res.message["tool_calls"][0]["function"]["name"], "ping_tool")
            self.assertEqual(json.loads(res.message["tool_calls"][0]["function"]["arguments"]), {"tag": "ok_0236"})
            self.assertEqual(captured_payloads[-1].get("min_p"), 0.0)

    # ------------------------------------------------------------------
    # F-05: Component version provenance (App 0.2.36 / Control 0.1.87 / Engine 0.1.84)
    # ------------------------------------------------------------------
    def test_f05_component_version_provenance_does_not_substitute_control_for_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(
                workspace_dir=Path(tmp),
                api_base_url="http://127.0.0.1:47831/v1",
                model_name="qwen4-35b-a3b-gsq-rco-iq3_xxs",
            )
            adapter = StrataAdapter(cfg, EventBus())

            api_models = {
                "qwen4-35b-a3b-gsq-rco-iq3_xxs": {
                    "id": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                    "context_length": 524288,
                }
            }
            native_payload = {
                "instances": [
                    {
                        "id": "inst-1",
                        "model": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                        "status": "ready",
                        "metrics": {
                            "engine": {
                                "model": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                                "version": "0.1.84",
                                "engine": "0.1.84",
                                "max_context": 524288,
                                "drafting": "dflash2",
                            }
                        },
                    }
                ]
            }
            html_spa = b"<!doctype html><html><body>Strata Desktop</body></html>"

            def routed_get(url: str, **kwargs):
                if url.endswith("/api/native"):
                    return _FakeHttpResp(200, json_body=native_payload)
                return _FakeHttpResp(200, content=html_spa, content_type="text/html")

            with patch("lapo.adapters.strata_adapter.requests.get", side_effect=routed_get), \
                 patch.object(adapter, "_query_api_models", return_value=(True, api_models, None)), \
                 patch.object(adapter, "count_tokens", return_value=(5, False)), \
                 patch.object(adapter, "_query_strata_cli_versions", return_value={"app": "0.2.36", "control": "0.1.87"}), \
                 patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value="strata"):
                insp = adapter.inspect_server()

            self.assertEqual(insp.detected_context_tokens, 524288)
            self.assertEqual(insp.engine_version, "0.1.84")
            self.assertEqual(insp.component_versions["app"], "0.2.36")
            self.assertEqual(insp.component_versions["control"], "0.1.87")
            self.assertEqual(insp.component_versions["engine"], "0.1.84")
            self.assertNotEqual(insp.engine_version, "0.1.87")
            self.assertNotEqual(insp.engine_version, "0.1.88")


if __name__ == "__main__":
    unittest.main()
