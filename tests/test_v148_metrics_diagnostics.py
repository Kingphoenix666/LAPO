"""Offline regression tests for v1.4.8 Workstream B (/metrics diagnostics & telemetry semantics)."""
from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import requests
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.adapters.strata_capabilities import normalize_strata_metrics
from lapo.config import RuntimeConfig
from lapo.core.usage_ledger import UsageLedger
from lapo.events import EventBus
from lapo.models import (
    CAPABILITY_SUPPORTED,
    CAPABILITY_UNKNOWN,
    CAPABILITY_UNSUPPORTED,
    PhaseDefinition,
    PhasePlan,
)
class _FakeGetResp:
    def __init__(self, status_code: int, content: bytes, content_type: str | None = None):
        self.status_code = status_code
        self.content = content
        self.headers = {}
        if content_type is not None:
            self.headers["Content-Type"] = content_type
class TestV148MetricsDiagnostics(unittest.TestCase):
    def _inspect_with_metrics_response(self, fake_get_side_effect, api_models=None):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-test")
            adapter = StrataAdapter(cfg, EventBus())
            if api_models is None:
                api_models = {"qwen4-test": {"id": "qwen4-test", "owned_by": "strata"}}
            def routed_get(url, **kwargs):
                if url.endswith("/metrics"):
                    return fake_get_side_effect(url, **kwargs)
                return _FakeGetResp(404, b"not found", "text/plain")
            with patch("lapo.adapters.strata_adapter.requests.get", side_effect=routed_get),                  patch.object(adapter, "_query_api_models", return_value=(True, api_models, None)),                  patch.object(adapter, "count_tokens", return_value=(4, False)),                  patch.object(adapter, "_query_strata_cli_versions", return_value={"app": "0.2.29", "control": "0.1.78"}),                  patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value=None):
                insp = adapter.inspect_server()
            return insp, adapter.last_metrics_fetch_diagnostic
    def test_valid_json_metrics_marks_supported_and_available(self) -> None:
        body = json.dumps({"totals": {"since": 100, "prompt_tokens": 50, "output_tokens": 20}}).encode("utf-8")
        insp, diag = self._inspect_with_metrics_response(
            lambda url, **kw: _FakeGetResp(200, body, "application/json; charset=utf-8")
        )
        self.assertEqual(insp.capabilities.get_capability("metrics_json"), CAPABILITY_SUPPORTED)
        self.assertIsInstance(diag, dict)
        self.assertEqual(diag["status"], "available")
        self.assertEqual(diag["reason"], "ok")
        self.assertEqual(diag["content_type"], "application/json")
        self.assertEqual(diag["http_status"], 200)
        self.assertEqual(diag["endpoint"], "/metrics")
    def test_html_proxy_response_200_stays_unknown_and_records_sanitized_diag(self) -> None:
        html = b"<!DOCTYPE html><html><body>SECRET_HTML_TOKEN_XYZ Strata Desktop</body></html>"
        insp, diag = self._inspect_with_metrics_response(
            lambda url, **kw: _FakeGetResp(200, html, "text/html; charset=utf-8")
        )
        self.assertEqual(insp.capabilities.get_capability("metrics_json"), CAPABILITY_UNKNOWN)
        self.assertEqual(diag["status"], "unavailable")
        self.assertEqual(diag["reason"], "html_proxy_response")
        self.assertEqual(diag["content_type"], "text/html")
        self.assertEqual(diag["http_status"], 200)
        self.assertNotIn("SECRET_HTML_TOKEN_XYZ", json.dumps(diag))
    def test_html_body_with_misleading_content_type_detected_as_html_proxy(self) -> None:
        html = b"<html><head><title>Login</title></head><body>Proxy</body></html>"
        insp, diag = self._inspect_with_metrics_response(
            lambda url, **kw: _FakeGetResp(200, html, "application/json")
        )
        self.assertEqual(insp.capabilities.get_capability("metrics_json"), CAPABILITY_UNKNOWN)
        self.assertEqual(diag["reason"], "html_proxy_response")
    def test_empty_body_malformed_json_and_non_json_stay_unknown(self) -> None:
        cases = [
            (_FakeGetResp(200, b"", "application/json"), "empty_response"),
            (_FakeGetResp(200, b"{not valid json", "application/json"), "invalid_json"),
            (_FakeGetResp(200, b"not a Prometheus exposition document", "text/plain"), "non_json_response"),
        ]
        for resp, expected_reason in cases:
            insp, diag = self._inspect_with_metrics_response(lambda url, r=resp, **kw: r)
            self.assertEqual(insp.capabilities.get_capability("metrics_json"), CAPABILITY_UNKNOWN)
            self.assertEqual(diag["status"], "unavailable")
            self.assertEqual(diag["reason"], expected_reason)
    def test_confirmed_non_html_404_405_501_marks_unsupported_but_html_404_stays_unknown(self) -> None:
        for code in (404, 405, 501):
            insp, diag = self._inspect_with_metrics_response(
                lambda url, c=code, **kw: _FakeGetResp(c, b'{"error":"not found"}', "application/json")
            )
            self.assertEqual(insp.capabilities.get_capability("metrics_json"), CAPABILITY_UNSUPPORTED)
            self.assertEqual(diag["reason"], f"http_{code}_unsupported")
        insp_html, diag_html = self._inspect_with_metrics_response(
            lambda url, **kw: _FakeGetResp(404, b"<!doctype html><html><body>404 proxy</body></html>", "text/html")
        )
        self.assertEqual(insp_html.capabilities.get_capability("metrics_json"), CAPABILITY_UNKNOWN)
        self.assertEqual(diag_html["reason"], "html_proxy_response")
    def test_timeout_and_connection_failure_stay_unknown(self) -> None:
        def raise_timeout(url, **kw):
            raise requests.Timeout("timed out")
        def raise_conn(url, **kw):
            raise requests.ConnectionError("refused")
        insp_t, diag_t = self._inspect_with_metrics_response(raise_timeout)
        self.assertEqual(insp_t.capabilities.get_capability("metrics_json"), CAPABILITY_UNKNOWN)
        self.assertEqual(diag_t["reason"], "timeout")
        insp_c, diag_c = self._inspect_with_metrics_response(raise_conn)
        self.assertEqual(insp_c.capabilities.get_capability("metrics_json"), CAPABILITY_UNKNOWN)
        self.assertEqual(diag_c["reason"], "connection_error")
    def test_prometheus_metrics_fallback_parses_numeric_samples_without_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-test")
            adapter = StrataAdapter(cfg, EventBus())
            html = b"<!doctype html><html><body>Proxy UI</body></html>"
            prometheus = b"\n".join([
                b"# HELP vllm:num_requests_running Running requests.",
                b"vllm:num_requests_running 2",
                b"strata:live_tok_s 41.5",
                b'strata:gpu_util{gpu="PRIVATE_LABEL"} 88.0',
                b"",
            ])

            def routed_get(url, **kwargs):
                accept = (kwargs.get("headers") or {}).get("Accept", "")
                if url.endswith("/metrics") and accept == "application/json":
                    return _FakeGetResp(200, html, "text/html")
                if url.endswith("/metrics") and "text/plain" in accept:
                    return _FakeGetResp(200, prometheus, "text/plain; version=0.0.4")
                return _FakeGetResp(404, b"not found", "text/plain")

            with patch("lapo.adapters.strata_adapter.requests.get", side_effect=routed_get):
                raw = adapter.fetch_strata_metrics()

            self.assertIsInstance(raw, dict)
            self.assertEqual(raw["_format"], "prometheus")
            self.assertEqual(raw["prometheus_metrics"]["vllm:num_requests_running"], 2.0)
            self.assertEqual(raw["prometheus_metrics"]["strata:live_tok_s"], 41.5)
            self.assertEqual(raw["prometheus_metrics"]["strata:gpu_util"], 88.0)
            self.assertNotIn("PRIVATE_LABEL", json.dumps(raw))
            normalized = normalize_strata_metrics(raw)
            self.assertEqual(normalized["metrics_format"], "prometheus")
            self.assertEqual(
                adapter.last_metrics_fetch_diagnostic["reason"],
                "ok_prometheus",
            )

    def test_model_metadata_populates_engine_family_and_version_without_metrics(self) -> None:
        api_models = {
            "qwen4-test": {
                "id": "qwen4-test",
                "owned_by": "strata",
                "meta": {"engine_family": "qwen4", "engine_version": "0.2.29"},
            }
        }
        insp, _diag = self._inspect_with_metrics_response(
            lambda _url, **_kw: _FakeGetResp(404, b"not found", "text/plain"),
            api_models=api_models,
        )
        self.assertEqual(insp.capabilities.engine_family, "qwen4")
        self.assertEqual(insp.engine_version, "0.2.29")
        self.assertEqual(insp.component_versions["engine_family"], "qwen4")
        self.assertEqual(insp.component_versions["engine"], "0.2.29")

    def test_usage_ledger_persists_sanitized_diagnostic_and_keeps_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-test")
            cfg.ensure_orchestrator_dirs()
            ledger = UsageLedger(cfg)
            dirty_diag = {
                "status": "unavailable",
                "reason": "html_proxy_response",
                "content_type": "text/html",
                "http_status": 200,
                "endpoint": "/metrics?token=SUPER_SECRET",
                "checked_at": "2026-12-10T10:00:00+00:00",
                "raw_html": "<html>SECRET_BODY</html>",
                "headers": {"Authorization": "Bearer TOP_SECRET"},
            }
            ledger.mark_started(strata_metrics_snapshot=None, metrics_fetch_diagnostic=dirty_diag)
            ledger.record_strata_metrics_end(None, metrics_fetch_diagnostic=dirty_diag)
            plan = PhasePlan(plan_id="test-plan", workspace=str(cfg.workspace_dir), phases=[PhaseDefinition(id=1, name="P1", prompt="test")], active_phase_id=1)
            json_p, md_p, report_obj, md_text = ledger.generate_final_reports(plan, [], [])
            summary = report_obj["inference_engine_summary"]
            self.assertEqual(summary["availability"], "unavailable")
            self.assertEqual(summary["telemetry_source"], "unavailable")
            self.assertIsNone(summary["measured_totals"]["prompt_tokens"])
            self.assertIsNone(summary["measured_totals"]["output_tokens"])
            self.assertEqual(summary["metrics_fetch"]["reason"], "html_proxy_response")
            self.assertEqual(summary["metrics_fetch"]["endpoint"], "/metrics")
            usage_text = cfg.usage_file.read_text(encoding="utf-8")
            for secret in ("SUPER_SECRET", "SECRET_BODY", "TOP_SECRET", "raw_html", "Authorization"):
                self.assertNotIn(secret, usage_text)
                self.assertNotIn(secret, md_text)
                self.assertNotIn(secret, json_p.read_text(encoding="utf-8"))
            self.assertIn("html_proxy_response", md_text)
    def test_prometheus_metrics_map_to_canonical_telemetry_and_final_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-test")
            cfg.ensure_orchestrator_dirs()
            adapter = StrataAdapter(cfg, EventBus())
            exposition = "\n".join([
                "vllm:prefix_cache_queries_total 1000 1765900000.125",
                "vllm:prefix_cache_hits_total 200 1765900000.125",
                "vllm:generation_tokens_total 400",
                "vllm:spec_decode_num_draft_tokens_total 50",
                "vllm:spec_decode_num_accepted_tokens_total 40",
                "vllm:num_requests_waiting 2",
                "vllm:kv_cache_usage_perc 0.6",
                "strata:engine_max_context 524288",
                "strata:live_tok_s 41.5",
                "strata:live_prefill_tok_s_mean 1200.0",
                "strata:live_prompt_read 2048",
                "strata:live_state{state=\"idle\"} 1",
                "strata:live_state{state=\"running\"} 1",
                "strata:totals_prompt_seconds_total 12.5",
                "strata:totals_decode_seconds_total 3.5",
                "strata:last_hit_rate 0.75",
                "strata:last_decode_tok_s 39.0",
                "strata:cpu 22.0",
                "strata:ram_used_bytes 34359738368",
                "strata:ram_total_bytes 68719476736",
                "strata:gpu_util{gpu=\"0\",device=\"NVIDIA {GPU}, private label\"} 75.5 1765900000.125",
                "strata:gpu_util{gpu=\"1\"} 45.0",
                "strata:gpu_mem_used_bytes{gpu=\"0\"} 1073741824",
                "strata:gpu_mem_used_bytes{gpu=\"1\"} 2147483648",
                "strata:gpu_mem_total_bytes{gpu=\"0\"} 8589934592",
                "strata:gpu_mem_total_bytes{gpu=\"1\"} 8589934592",
                "strata:gpu_temp_celsius{gpu=\"0\"} 65",
                "strata:gpu_temp_celsius{gpu=\"1\"} 61",
            ])
            raw = adapter._parse_prometheus_metrics(exposition)
            self.assertIsInstance(raw, dict)
            self.assertEqual(raw["_format"], "prometheus")
            self.assertNotIn("private label", json.dumps(raw))
            self.assertEqual(len(raw["prometheus_series"]["strata:gpu_util"]), 2)

            normalized = normalize_strata_metrics(raw)
            self.assertEqual(normalized["engine"]["max_context"], 524288)
            self.assertEqual(normalized["totals"]["prompt_tokens"], 1000)
            self.assertEqual(normalized["totals"]["prompt_tokens_reused"], 200)
            self.assertEqual(normalized["totals"]["output_tokens"], 400)
            self.assertEqual(normalized["totals"]["decode_ms"], 3500.0)
            self.assertEqual(normalized["totals"]["drafts_offered"], 50)
            self.assertEqual(normalized["totals"]["drafts_accepted"], 40)
            self.assertEqual(normalized["live"]["decode_tok_s"], 41.5)
            self.assertEqual(normalized["live"]["queued_requests"], 2)
            self.assertEqual(normalized["live"]["kv_cache_usage_pct"], 60.0)
            self.assertEqual(normalized["live"]["state"], "running")
            self.assertEqual(normalized["request_summary"]["latest_hit_rate"], 0.75)
            self.assertEqual(normalized["hardware"]["gpu_count"], 2)
            self.assertEqual(normalized["hardware"]["gpus"][1]["gpu_util_pct"], 45.0)
            self.assertNotIn("engine", normalized["missing_groups"])
            self.assertNotIn("totals", normalized["missing_groups"])
            self.assertNotIn("live", normalized["missing_groups"])
            self.assertNotIn("hardware", normalized["missing_groups"])
            self.assertNotIn("requests", normalized["missing_groups"])

            ledger = UsageLedger(cfg)
            ledger.mark_started(strata_metrics_snapshot=raw)
            ledger.record_strata_metrics_end(raw)
            plan = PhasePlan(
                plan_id="prometheus-plan",
                workspace=str(cfg.workspace_dir),
                phases=[PhaseDefinition(id=1, name="P1", prompt="test")],
                active_phase_id=1,
            )
            _json_path, _md_path, report, md_text = ledger.generate_final_reports(plan, [], [])
            inference = report["inference_engine_summary"]
            self.assertEqual(inference["prometheus_metrics"]["sample_count"], len(raw["prometheus_metrics"]))
            self.assertEqual(len(inference["hardware_sample"]["gpus"]), 2)
            self.assertIn("Prometheus metric:", md_text)

    def test_prometheus_parser_handles_quoted_braces_timestamps_and_caps(self) -> None:
        lines = [
            f"metric_{index:03d} {index}"
            for index in range(498)
        ]
        lines.extend([f"metric_001 {index}" for index in range(40)])
        lines.extend([
            "metric_000 100 1765900000.125",
            "strata:bad_nan NaN",
            "strata:bad_inf +Inf",
            "metric_498 498",
            "strata:gpu_util{gpu=\"0\",description=\"adapter {A}, high load\"} 77.5 1765900000.125",
            "metric_500 500",
        ])
        parsed = StrataAdapter._parse_prometheus_metrics("\n".join(lines))
        self.assertIsNotNone(parsed)
        self.assertEqual(len(parsed["prometheus_metrics"]), 500)
        self.assertEqual(parsed["prometheus_metrics"]["metric_000"], [0.0, 100.0])
        self.assertEqual(len(parsed["prometheus_metrics"]["metric_001"]), 32)
        self.assertNotIn("metric_500", parsed["prometheus_metrics"])
        self.assertNotIn("strata:bad_nan", parsed["prometheus_metrics"])
        self.assertNotIn("strata:bad_inf", parsed["prometheus_metrics"])
        gpu_rows = parsed["prometheus_series"]["strata:gpu_util"]
        self.assertEqual(gpu_rows[0]["labels"], {"gpu": "0"})
        self.assertEqual(gpu_rows[0]["value"], 77.5)

    def test_timeout_does_not_trigger_prometheus_fallback_probes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-test")
            adapter = StrataAdapter(cfg, EventBus())

            def timeout_primary(_url, **_kwargs):
                adapter._last_http_json_diag = adapter._make_fetch_diag(
                    status="unavailable",
                    reason="timeout",
                    content_type=None,
                    http_status=None,
                    endpoint="/metrics",
                )
                return None

            with (
                patch("lapo.adapters.strata_adapter.should_probe_strata_endpoints", return_value=True),
                patch.object(adapter, "_safe_get_json", side_effect=timeout_primary),
                patch.object(adapter, "_safe_get_prometheus") as fallback,
            ):
                result = adapter.fetch_strata_metrics()

            self.assertIsNone(result)
            fallback.assert_not_called()
            self.assertEqual(adapter.last_metrics_fetch_diagnostic["reason"], "timeout")

    def test_engine_version_source_and_nested_version_are_accurate(self) -> None:
        result = StrataAdapter._extract_engine_version_with_source((
            ("v1_models_metadata", {"engine": {"version": "0.2.29"}}),
            ("server_metadata", {"engine_version": "0.2.28"}),
        ))
        self.assertEqual(result, ("0.2.29", "v1_models_metadata.engine.version"))

        bool_ignored = StrataAdapter._extract_engine_version_with_source((
            ("v1_models_metadata", {"engine_version": True}),
            ("server_metadata", {"engine_build": "0.2.27"}),
        ))
        self.assertEqual(bool_ignored, ("0.2.27", "server_metadata.engine_build"))

    def test_def03_prompt_tokens_total_precedence_over_prefix_cache_queries(self) -> None:
        exposition = "\n".join([
            "vllm:prefix_cache_queries_total 0",
            "vllm:prompt_tokens_total 12500",
        ])
        raw = StrataAdapter._parse_prometheus_metrics(exposition)
        self.assertIsInstance(raw, dict)
        normalized = normalize_strata_metrics(raw)
        self.assertIsInstance(normalized, dict)
        self.assertEqual(normalized["totals"]["prompt_tokens"], 12500)

    def test_def04_single_unknown_epoch_observation_hardware_fields_and_unified_delta_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-test")
            cfg.ensure_orchestrator_dirs()
            start_raw = StrataAdapter._parse_prometheus_metrics("\n".join([
                "vllm:prompt_tokens_total 1000",
                "vllm:generation_tokens_total 100",
                "strata:cpu 18.0",
                'strata:gpu_power_watts{gpu="0"} 140.0',
            ]))
            end_raw = StrataAdapter._parse_prometheus_metrics("\n".join([
                "vllm:prompt_tokens_total 2500",
                "vllm:generation_tokens_total 400",
                "strata:cpu 22.0",
                'strata:gpu_power_watts{gpu="0"} 185.5',
            ]))
            self.assertIsInstance(start_raw, dict)
            self.assertIsInstance(end_raw, dict)

            ledger = UsageLedger(cfg)
            ledger.mark_started(strata_metrics_snapshot=start_raw)
            ledger.begin_phase_telemetry(1, "Phase 1", start_raw)
            phase_tel = ledger.end_phase_telemetry(1, "Phase 1", "completed", end_raw)
            ledger.record_strata_metrics_end(end_raw)

            # Canonical Fail-Closed policy: missing `since` withholds deltas identically
            # at both phase level and session level.
            self.assertEqual(phase_tel["epoch_status"], "unknown")
            self.assertFalse(phase_tel["epoch_reset"])
            self.assertIsNone(phase_tel["prompt_tokens_delta"])
            self.assertIsNone(phase_tel["output_tokens_delta"])

            plan = PhasePlan(
                plan_id="def04-plan",
                workspace=str(cfg.workspace_dir),
                phases=[PhaseDefinition(id=1, name="Phase 1", prompt="test")],
                active_phase_id=1,
            )
            _json_p, _md_p, report, _md = ledger.generate_final_reports(plan, [], [])
            summary = report["inference_engine_summary"]
            self.assertEqual(summary["epoch_status"], "unknown")
            self.assertIsNone(summary["measured_totals"]["prompt_tokens"])
            self.assertIsNone(summary["measured_totals"]["output_tokens"])

            epoch_obs = [
                obs for obs in summary["observations"]
                if "epoch" in obs.lower() or "since" in obs.lower()
            ]
            self.assertEqual(len(epoch_obs), 1)
            self.assertFalse(
                any("hardware telemetry was unavailable" in obs.lower() for obs in summary["observations"])
            )
            self.assertEqual(summary["hardware_sample"]["cpu_pct"], 22.0)
            self.assertEqual(summary["hardware_sample"]["gpu_power_w"], 185.5)

    def test_def06_gpu_aggregation_no_fake_gpu0_collision_no_none_and_provenance(self) -> None:
        from lapo.adapters.strata_capabilities import inspect_runtime_capabilities

        # 1) Series lacking an explicit numeric `gpu` label must never be fabricated as GPU 0.
        unlabelled = StrataAdapter._parse_prometheus_metrics("\n".join([
            'strata:gpu_util{state="running"} 88.0',
            "strata:gpu_power_watts 150.0",
        ]))
        norm_unlabelled = normalize_strata_metrics(unlabelled)
        self.assertNotIn("gpus", norm_unlabelled["hardware"])
        self.assertNotIn("gpu_util_pct", norm_unlabelled["hardware"])
        self.assertNotIn("gpu_power_w", norm_unlabelled["hardware"])

        # 2) Duplicate series for the same (gpu_id, field) must be flagged ambiguous (no last-write-wins),
        #    and absent fields must not be inserted with None values.
        colliding = StrataAdapter._parse_prometheus_metrics("\n".join([
            'strata:gpu_util{gpu="0",dim="a"} 70.0',
            'strata:gpu_util{gpu="0",dim="b"} 95.0',
            'strata:gpu_power_watts{gpu="0"} 185.5',
        ]))
        norm_colliding = normalize_strata_metrics(colliding)
        hw = norm_colliding["hardware"]
        self.assertEqual(hw["gpu_count"], 1)
        self.assertEqual(hw["gpu_power_w"], 185.5)
        self.assertNotIn("gpu_util_pct", hw)
        self.assertNotIn("gpu_util_pct", hw["gpus"][0])
        self.assertNotIn("gpu_temp_c", hw)
        self.assertNotIn("gpu_mem_used_bytes", hw)
        self.assertEqual(len(hw.get("ambiguous_gpu_metrics") or []), 1)
        self.assertEqual(hw["ambiguous_gpu_metrics"][0]["gpu"], "0")
        self.assertEqual(hw["ambiguous_gpu_metrics"][0]["field"], "gpu_util_pct")

        # 3) Provenance endpoint must reflect the actual successful scrape endpoint.
        rc, _ready, _reason = inspect_runtime_capabilities(
            model_id="qwen4-test",
            api_ok=True,
            model_obj={"id": "qwen4-test", "owned_by": "strata"},
            props=None,
            model_props=None,
            status=None,
            metrics=colliding,
            metrics_checked=True,
            vision_capability="unknown",
            vision_source=None,
            cli_available=False,
            metrics_fetch_diagnostic={
                "status": "available",
                "reason": "ok_prometheus",
                "endpoint": "/metrics/prometheus",
                "http_status": 200,
            },
        )
        self.assertEqual(rc.get_capability("metrics_prometheus"), CAPABILITY_SUPPORTED)
        self.assertEqual(rc.capability_sources.get("metrics_prometheus"), "/metrics/prometheus")

    def test_strata_desktop_api_native_fallback_maps_metrics_and_engine_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="qwen4-35b-a3b-gsq-rco-iq3_xxs")
            cfg.ensure_orchestrator_dirs()
            adapter = StrataAdapter(cfg, EventBus())
            html = b"<!doctype html><html><body>Strata UI</body></html>"
            native_payload = json.dumps({
                "available": True,
                "defaultId": "inst-1",
                "instances": [
                    {
                        "id": "inst-1",
                        "apiModelId": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                        "metrics": {
                            "engine": {"version": "0.1.81", "drafting": "dflash2", "max_context": 524288},
                            "totals": {
                                "since": 1797549058.6987257,
                                "requests": 10,
                                "prompt_tokens": 50000,
                                "reused": 40000,
                                "output_tokens": 1500,
                                "decode_ms": 20000.0,
                            },
                            "hardware": {
                                "gpu_util": 35.0,
                                "gpu_mem_used": 12151922688,
                                "gpu_mem_total": 12878610432,
                                "gpu_temp": 50.0,
                                "gpu_power": 185.5,
                                "cpu": 14.5,
                                "ram_used": 26198106112,
                                "ram_total": 34109440000,
                            },
                            "hardware_static": {"gpu_name": "NVIDIA GeForce RTX 4070"},
                        },
                    }
                ],
            }).encode("utf-8")

            def routed_get(url, **kwargs):
                if url.endswith("/metrics") or url.endswith("/metrics/prometheus"):
                    return _FakeGetResp(200, html, "text/html; charset=utf-8")
                if url.endswith("/api/native"):
                    return _FakeGetResp(200, native_payload, "application/json")
                return _FakeGetResp(404, b"not found", "text/plain")

            api_models = {"qwen4-35b-a3b-gsq-rco-iq3_xxs": {"id": "qwen4-35b-a3b-gsq-rco-iq3_xxs", "owned_by": "strata"}}
            with (
                patch("lapo.adapters.strata_adapter.requests.get", side_effect=routed_get),
                patch.object(adapter, "_query_api_models", return_value=(True, api_models, None)),
                patch.object(adapter, "count_tokens", return_value=(4, False)),
                patch.object(adapter, "_query_strata_cli_versions", return_value={"app": None, "control": None}),
                patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value=None),
            ):
                insp = adapter.inspect_server()

            self.assertEqual(insp.engine_version, "0.1.81")
            self.assertEqual(adapter.last_metrics_fetch_diagnostic["endpoint"], "/api/native")
            self.assertEqual(adapter.last_metrics_fetch_diagnostic["reason"], "ok_native_instance")
            self.assertEqual(insp.capabilities.get_capability("metrics_json"), CAPABILITY_SUPPORTED)
            self.assertEqual(insp.capabilities.capability_sources.get("metrics_json"), "/api/native")
            norm = insp.server_metadata["normalized_metrics"]
            self.assertEqual(norm["hardware"]["cpu_pct"], 14.5)
            self.assertEqual(norm["hardware"]["gpu_power_w"], 185.5)

if __name__ == "__main__":
    unittest.main()
