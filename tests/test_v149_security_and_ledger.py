"""Security, secret redaction, additive usage ledger, networking/proxy matrix,
and v1.4.8 backward-compatibility tests for LAPO v1.4.9 (Step 1.4).
"""
from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import LOCAL_BYPASS_PROXIES, RuntimeConfig
from lapo.core.phase_manager import PhaseManager
from lapo.core.recovery_manager import RecoveryManager
from lapo.core.usage_ledger import UsageLedger
from lapo.models import PhasePlan, atomic_write_json
class TestSecurityAndRedactionInArtifacts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
    def tearDown(self) -> None:
        self._tmp.cleanup()
    def test_usage_json_sanitizes_endpoint_and_tracks_additive_metadata(self) -> None:
        secret_key = "sk-live-super-secret-usage-9999"
        cfg = RuntimeConfig(
            workspace_dir=self.ws,
            api_base_url="https://user:pass123@api.vendor.com/v1?api_key=querysecret77&org=team",
            api_key=secret_key,
            model_name="cloud-coder-1",
        )
        cfg.ensure_orchestrator_dirs()
        ledger = UsageLedger(cfg)
        ledger.mark_started(
            detected_ctx=128000,
            runtime_capabilities={"provider": "openai_compatible", "model_id": "cloud-coder-1"},
            metrics_fetch_diagnostic={"status": "not_applicable", "reason": "remote_endpoint", "endpoint": "/metrics"},
            provider_category="remote_openai_compatible",
        )
        ledger.record_provider_error("rate_limited")
        ledger.record_provider_error("rate_limited")
        ledger.record_provider_error("auth_rejected")
        raw_text = cfg.usage_file.read_text(encoding="utf-8")
        self.assertNotIn(secret_key, raw_text)
        self.assertNotIn("pass123", raw_text)
        self.assertNotIn("querysecret77", raw_text)
        data = json.loads(raw_text)
        self.assertEqual(data["sanitized_endpoint"], "https://api.vendor.com/v1?org=team")
        self.assertEqual(data["api_base_url"], "https://api.vendor.com/v1?org=team")
        self.assertEqual(data["provider_category"], "remote_openai_compatible")
        self.assertEqual(data["telemetry_status"], "not_applicable")
        self.assertEqual(data["provider_error_counts"], {"rate_limited": 2, "auth_rejected": 1})
    def test_journal_redacts_credentials_while_preserving_full_recovery_history(self) -> None:
        secret_key = "sk-prod-journal-secret-8888"
        cfg = RuntimeConfig(
            workspace_dir=self.ws,
            api_base_url="https://api.openai.com/v1",
            api_key=secret_key,
            model_name="gpt-4o",
        )
        cfg.ensure_orchestrator_dirs()
        rm = RecoveryManager(cfg)
        messages = [
            {"role": "system", "content": "LAPO system protocol instructions."},
            {
                "role": "user",
                "content": (
                    "Build app.py. Previous trace had Authorization: Bearer sk-leaked-bearer-123456 "
                    f"and key {secret_key} and https://admin:pw99@host/v1?token=tok_secret_55"
                ),
            },
            {
                "role": "assistant",
                "content": "def compute(x: int) -> int:\n    return x * 2\n",
            },
        ]
        rm.save_journal(messages)
        raw_journal = cfg.journal_file.read_text(encoding="utf-8")
        self.assertNotIn(secret_key, raw_journal)
        self.assertNotIn("sk-leaked-bearer-123456", raw_journal)
        self.assertNotIn("admin:pw99@", raw_journal)
        self.assertNotIn("tok_secret_55", raw_journal)
        # Full conversation history & code must remain intact for crash recovery
        loaded = rm.load_journal()
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(len(loaded), 3)
        self.assertEqual(loaded[0]["content"], "LAPO system protocol instructions.")
        self.assertIn("Build app.py.", loaded[1]["content"])
        self.assertEqual(loaded[2]["content"], "def compute(x: int) -> int:\n    return x * 2\n")
    def test_config_to_safe_dict_excludes_api_key_and_sanitizes_urls_and_proxies(self) -> None:
        cfg = RuntimeConfig(
            workspace_dir=self.ws,
            api_base_url="https://u:pw@api.example.com/v1?api_key=leakme",
            api_key="sk-never-export-this",
            primary_proxy="http://puser:ppass@192.168.1.3:38861",
            fallback_proxy="http://fuser:fpass@192.168.1.6:33877",
        )
        safe = cfg.to_safe_dict()
        dumped = json.dumps(safe)
        self.assertNotIn("api_key", safe)
        self.assertNotIn("sk-never-export-this", dumped)
        self.assertNotIn("u:pw@", dumped)
        self.assertNotIn("leakme", dumped)
        self.assertNotIn("puser:ppass", dumped)
        self.assertNotIn("fuser:fpass", dumped)
        self.assertEqual(safe["api_base_url"], "https://api.example.com/v1")
        self.assertEqual(safe["primary_proxy"], "http://192.168.1.3:38861")
        self.assertEqual(safe["fallback_proxy"], "http://192.168.1.6:33877")
class TestNetworkingAndProxyRoutingMatrix(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
    def tearDown(self) -> None:
        self._tmp.cleanup()
    def test_loopback_and_private_lan_always_bypass_proxy_by_default(self) -> None:
        for url in ("http://127.0.0.1:47831/v1", "http://localhost:1234/v1", "http://192.168.1.50:1234/v1", "http://10.0.0.5:8000/v1"):
            cfg = RuntimeConfig(
                workspace_dir=self.ws,
                api_base_url=url,
                primary_proxy="192.168.1.3:38861",
                fallback_proxy="192.168.1.6:33877",
                route_api_via_proxy=False,
            )
            adp = StrataAdapter(cfg)
            self.assertEqual(adp._proxies, LOCAL_BYPASS_PROXIES)
    def test_remote_https_uses_primary_then_fallback_then_direct_when_unavailable(self) -> None:
        cfg = RuntimeConfig(
            workspace_dir=self.ws,
            api_base_url="https://api.openai.com/v1",
            primary_proxy="192.168.1.3:38861",
            fallback_proxy="192.168.1.6:33877",
            route_api_via_proxy=True,
        )
        # 1) Primary reachable
        with patch("lapo.config.probe_proxy_tcp", side_effect=lambda u, timeout=1.2: "192.168.1.3:38861" in (u or "")):
            adp1 = StrataAdapter(cfg)
            self.assertEqual(adp1._proxies, {"http": "http://192.168.1.3:38861", "https": "http://192.168.1.3:38861"})
            self.assertIn("primary", adp1.api_route_summary)
        # 2) Primary down, fallback reachable
        with patch("lapo.config.probe_proxy_tcp", side_effect=lambda u, timeout=1.2: "192.168.1.6:33877" in (u or "")):
            adp2 = StrataAdapter(cfg)
            self.assertEqual(adp2._proxies, {"http": "http://192.168.1.6:33877", "https": "http://192.168.1.6:33877"})
            self.assertIn("fallback", adp2.api_route_summary)
        # 3) Both proxies unavailable -> safe direct bypass without crash
        with patch("lapo.config.probe_proxy_tcp", return_value=False):
            adp3 = StrataAdapter(cfg)
            self.assertEqual(adp3._proxies, LOCAL_BYPASS_PROXIES)
            self.assertIn("unreachable", adp3.api_route_summary)
class TestV148BackwardCompatibility(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
    def tearDown(self) -> None:
        self._tmp.cleanup()
    def test_v148_config_plan_and_usage_load_unchanged(self) -> None:
        v148_cfg_dict = {
            "workspace_dir": str(self.ws),
            "api_base_url": "http://127.0.0.1:47831/v1",
            "model_name": "qwen4-35b-a3b",
            "context_setting": "512K",
            "tool_protocol": "auto",
            "reasoning_effort": "xhigh",
        }
        cfg = RuntimeConfig.from_dict(v148_cfg_dict)
        self.assertEqual(cfg.model_name, "qwen4-35b-a3b")
        self.assertEqual(cfg.reasoning_effort, "xhigh")
        cfg.ensure_orchestrator_dirs()
        # Legacy v1.4.8 usage.json without v1.4.9 keys loads cleanly
        legacy_usage = {
            "started_at": "2026-12-01T00:00:00+00:00",
            "active_model": "qwen4-35b-a3b",
            "api_base_url": "http://127.0.0.1:47831/v1",
            "request_count": 12,
            "tool_call_count": 20,
        }
        atomic_write_json(cfg.usage_file, legacy_usage)
        ledger = UsageLedger(cfg)
        self.assertEqual(ledger.data["request_count"], 12)
        self.assertEqual(ledger.data["tool_call_count"], 20)
        self.assertIsInstance(ledger.data["provider_error_counts"], dict)
        # Legacy v1.4.8 phase plan loads unchanged
        pm = PhaseManager(cfg)
        plan = pm.create_plan([{"name": "Phase 1", "prompt": "Build core."}])
        reloaded = PhasePlan.from_manifest_dict(plan.to_manifest_dict())
        self.assertEqual(reloaded.plan_id, plan.plan_id)
        self.assertEqual(len(reloaded.phases), 1)
if __name__ == "__main__":
    unittest.main()
