"""Offline regression tests for v1.4.8 Workstream A (Qwen4 reasoning & sampling correctness)."""
from __future__ import annotations
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import QWEN4_THINKING_SAMPLING_DEFAULTS, RuntimeConfig, normalize_sampling_overrides
from lapo.events import EventBus, EventType
from lapo.models import (
    CAPABILITY_SUPPORTED,
    CAPABILITY_UNKNOWN,
    SUPPORTED_REASONING_EFFORTS,
    resolve_reasoning_policy,
)
class _DummyPostResp:
    status_code = 200
    headers = {"Content-Type": "application/json"}
    content = b'{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}'
    text = content.decode("utf-8")
    def raise_for_status(self):
        return None
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def json(self):
        return {
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
def _make_verified_qwen4_adapter(tmp: str, **cfg_kwargs) -> StrataAdapter:
    model_id = "qwen4-35b-a3b-gsq-rco-iq3_xxs"
    cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name=model_id, **cfg_kwargs)
    adapter = StrataAdapter(cfg, EventBus())
    api_models = {
        model_id: {
            "id": model_id,
            "owned_by": "strata",
            "context_length": 524288,
            "architecture": {"input_modalities": ["text"]},
        }
    }
    local_cfg = {
        "exe": "component:strata-q4-lite",
        "arch": "qwen4exp_q4_lite",
        "model_source": "strata_pack",
        "effort": "high",
        "qwen4_mtp_mode": "auto",
    }
    cli_engines = {"q4_lite": {"version": "0.1.77", "backend": "cuda", "in_use": True}}
    with patch.object(adapter, "_safe_get_json", return_value=None),          patch.object(adapter, "_query_api_models", return_value=(True, api_models, None)),          patch.object(adapter, "count_tokens", return_value=(4, False)),          patch.object(adapter, "_query_strata_cli_versions", return_value={"app": "0.2.29", "control": "0.1.78"}),          patch.object(adapter, "_query_strata_local_model_config", return_value=local_cfg),          patch.object(adapter, "_query_strata_cli_engines", return_value=cli_engines),          patch("lapo.adapters.strata_adapter._resolve_cli_binary", return_value="strata.cmd"):
        insp = adapter.inspect_server()
    assert insp.capabilities.get_capability("reasoning_effort") == CAPABILITY_SUPPORTED
    assert insp.capabilities.get_capability("reasoning_budget") == CAPABILITY_UNKNOWN
    return adapter
class TestV148Qwen4ReasoningPolicy(unittest.TestCase):
    def test_all_five_canonical_reasoning_efforts_pass_through_exact_wire_values(self) -> None:
        self.assertEqual(SUPPORTED_REASONING_EFFORTS, ("none", "low", "medium", "high", "xhigh"))
        with tempfile.TemporaryDirectory() as tmp:
            adapter = _make_verified_qwen4_adapter(tmp)
            for effort in SUPPORTED_REASONING_EFFORTS:
                captured = []
                def fake_post(url, headers=None, json=None, **kwargs):
                    captured.append(dict(json or {}))
                    return _DummyPostResp()
                with patch("lapo.adapters.strata_adapter.requests.post", side_effect=fake_post):
                    adapter.chat_completion(
                        [{"role": "user", "content": "ping"}],
                        max_tokens=128,
                        stream=False,
                        reasoning_effort=effort,
                        reasoning_budget_tokens=None,
                    )
                self.assertEqual(captured[-1]["reasoning_effort"], effort)
                self.assertNotIn("reasoning_budget_tokens", captured[-1])
                self.assertEqual(captured[-1]["temperature"], 0.15)
    def test_incompatible_qwen4_effort_and_budget_rejected_before_http(self) -> None:
        cases = [
            # (global_effort, global_budget, phase_effort, phase_budget)
            ("xhigh", 4096, None, None),
            ("high", None, None, 2048),
            (None, 4096, "medium", None),
            ("inherit", None, "low", 0),
            ("none", 1024, "inherit", None),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            adapter = _make_verified_qwen4_adapter(tmp)
            for g_eff, g_bud, p_eff, p_bud in cases:
                eff, bud = resolve_reasoning_policy(
                    global_effort=g_eff,
                    global_budget_tokens=g_bud,
                    phase_effort=p_eff,
                    phase_budget_tokens=p_bud,
                )
                with patch("lapo.adapters.strata_adapter.requests.post") as mock_post:
                    with self.assertRaises(ValueError) as ctx:
                        adapter.chat_completion(
                            [{"role": "user", "content": "ping"}],
                            max_tokens=128,
                            stream=False,
                            reasoning_effort=eff,
                            reasoning_budget_tokens=bud,
                        )
                    mock_post.assert_not_called()
                msg = str(ctx.exception)
                self.assertIn("reasoning_effort", msg)
                self.assertIn("reasoning_budget_tokens", msg)
    def test_non_qwen4_provider_not_blocked_by_qwen4_conflict_guard(self) -> None:
        captured = []
        def fake_post(url, headers=None, json=None, **kwargs):
            captured.append(dict(json or {}))
            return _DummyPostResp()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp), model_name="other-model")
            adapter = StrataAdapter(cfg, EventBus())
            adapter.capabilities.provider = "openai_compatible"
            adapter.capabilities.engine_family = "qwen3"
            adapter.capabilities.set_capability("reasoning_effort", CAPABILITY_SUPPORTED, "test")
            adapter.capabilities.set_capability("reasoning_budget", CAPABILITY_SUPPORTED, "test")
            with patch("lapo.adapters.strata_adapter.requests.post", side_effect=fake_post):
                adapter.chat_completion(
                    [{"role": "user", "content": "ping"}],
                    max_tokens=128,
                    stream=False,
                    reasoning_effort="high",
                    reasoning_budget_tokens=1024,
                )
            self.assertEqual(captured[-1]["reasoning_effort"], "high")
            self.assertEqual(captured[-1]["reasoning_budget_tokens"], 1024)
    def test_thinking_sampling_profile_behavior_for_xhigh_omitted_and_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Profile disabled -> no Qwen4 sampling keys
            adapter_off = _make_verified_qwen4_adapter(tmp, qwen4_sampling_profile=False)
            seen = []
            with patch("lapo.adapters.strata_adapter.requests.post", side_effect=lambda *a, **kw: (seen.append(dict(kw["json"])), _DummyPostResp())[1]):
                adapter_off.chat_completion([{"role": "user", "content": "hi"}], 128, stream=False, reasoning_effort="xhigh")
            for k in QWEN4_THINKING_SAMPLING_DEFAULTS:
                self.assertNotIn(k, seen[-1])
            # 2) Profile enabled + xhigh -> defaults injected
            adapter_on = _make_verified_qwen4_adapter(tmp, qwen4_sampling_profile=True)
            with patch("lapo.adapters.strata_adapter.requests.post", side_effect=lambda *a, **kw: (seen.append(dict(kw["json"])), _DummyPostResp())[1]):
                adapter_on.chat_completion([{"role": "user", "content": "hi"}], 128, stream=False, reasoning_effort="xhigh")
            for k, v in QWEN4_THINKING_SAMPLING_DEFAULTS.items():
                self.assertEqual(seen[-1][k], v)
            self.assertEqual(seen[-1]["temperature"], 0.15)
            # 3) Profile enabled + omitted effort -> defaults still injected (do not assume thinking disabled)
            with patch("lapo.adapters.strata_adapter.requests.post", side_effect=lambda *a, **kw: (seen.append(dict(kw["json"])), _DummyPostResp())[1]):
                adapter_on.chat_completion([{"role": "user", "content": "hi"}], 128, stream=False, reasoning_effort=None)
            for k, v in QWEN4_THINKING_SAMPLING_DEFAULTS.items():
                self.assertEqual(seen[-1][k], v)
            # 4) Profile enabled + effort='none' -> built-in Thinking defaults skipped & logged, explicit overrides preserved
            logs = []
            adapter_none = _make_verified_qwen4_adapter(
                tmp,
                qwen4_sampling_profile=True,
                sampling_overrides={"top_p": 0.8},
            )
            adapter_none.events.subscribe(lambda ev: logs.append(ev) if ev.type == EventType.LOG else None)
            with patch("lapo.adapters.strata_adapter.requests.post", side_effect=lambda *a, **kw: (seen.append(dict(kw["json"])), _DummyPostResp())[1]):
                adapter_none.chat_completion([{"role": "user", "content": "hi"}], 128, stream=False, reasoning_effort="none")
            self.assertEqual(seen[-1]["reasoning_effort"], "none")
            self.assertEqual(seen[-1]["top_p"], 0.8)
            for k in ("top_k", "min_p", "presence_penalty", "repetition_penalty"):
                self.assertNotIn(k, seen[-1])
            self.assertTrue(any("reasoning_effort='none'" in ev.message for ev in logs))
    def test_sampling_overrides_reject_non_finite_booleans_and_bad_types(self) -> None:
        bad_cases = [
            ({"top_p": float("nan")}, "top_p"),
            ({"top_p": float("inf")}, "top_p"),
            ({"min_p": float("-inf")}, "min_p"),
            ({"presence_penalty": float("nan")}, "presence_penalty"),
            ({"repetition_penalty": float("inf")}, "repetition_penalty"),
            ({"top_k": float("inf")}, "top_k"),
            ({"top_k": float("nan")}, "top_k"),
            ({"top_p": True}, "top_p"),
            ({"top_k": False}, "top_k"),
            ({"top_p": "not-a-number"}, "top_p"),
        ]
        for payload, bad_key in bad_cases:
            with self.assertRaises(ValueError) as ctx:
                normalize_sampling_overrides(payload)
            self.assertIn(bad_key, str(ctx.exception))
    def test_v147_config_roundtrip_without_new_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v147_dict = {
                "workspace_dir": tmp,
                "model_name": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                "temperature": 0.15,
                "reasoning_effort": "xhigh",
            }
            cfg = RuntimeConfig.from_dict(v147_dict)
            self.assertFalse(cfg.qwen4_sampling_profile)
            self.assertIsNone(cfg.sampling_overrides)
            self.assertFalse(cfg.strata_qwen4_effort_opt_in)
            safe = cfg.to_safe_dict()
            self.assertNotIn("qwen4_sampling_profile", safe)
            self.assertNotIn("sampling_overrides", safe)
            self.assertNotIn("strata_qwen4_effort_opt_in", safe)
    def test_qwen3_and_non_strata_never_receive_qwen4_sampling_keys(self) -> None:
        for provider, family in (("strata", "qwen3"), ("openai_compatible", "qwen4"), ("lm_studio", "unknown")):
            with tempfile.TemporaryDirectory() as tmp:
                cfg = RuntimeConfig(
                    workspace_dir=Path(tmp),
                    model_name="qwen4-35b-a3b-gsq-rco-iq3_xxs",
                    qwen4_sampling_profile=True,
                    sampling_overrides={"top_k": 20},
                )
                adapter = StrataAdapter(cfg, EventBus())
                adapter.capabilities.provider = provider
                adapter.capabilities.engine_family = family
                seen = []
                with patch("lapo.adapters.strata_adapter.requests.post", side_effect=lambda *a, **kw: (seen.append(dict(kw["json"])), _DummyPostResp())[1]):
                    adapter.chat_completion([{"role": "user", "content": "hi"}], 128, stream=False)
                for k in QWEN4_THINKING_SAMPLING_DEFAULTS:
                    self.assertNotIn(k, seen[-1])
    def test_cli_and_project_settings_roundtrip_sampling_profile_and_overrides(self) -> None:
        from lapo.cli_parser import build_parser
        from lapo.cli_config import _load_config_from_args
        with tempfile.TemporaryDirectory() as tmp:
            parser = build_parser()
            args = parser.parse_args([
                "run",
                "--workspace", tmp,
                "--model", "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                "--temperature", "1.0",
                "--qwen4-sampling-profile",
            ])
            cfg, _ = _load_config_from_args(args)
            cfg.sampling_overrides = {"top_p": 0.9, "top_k": 24}
            cfg.ensure_orchestrator_dirs()
            settings_path = cfg.project_settings_file
            settings_path.write_text(json.dumps(cfg.to_safe_dict(), indent=2), encoding="utf-8")
            saved_dict = RuntimeConfig.load_project_settings(Path(tmp))
            self.assertIsInstance(saved_dict, dict)
            loaded = RuntimeConfig.from_dict(saved_dict)
            self.assertTrue(loaded.qwen4_sampling_profile)
            self.assertEqual(loaded.temperature, 1.0)
            self.assertEqual(loaded.sampling_overrides, {"top_p": 0.9, "top_k": 24})


if __name__ == "__main__":
    unittest.main()
