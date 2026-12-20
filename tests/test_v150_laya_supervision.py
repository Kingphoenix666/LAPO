"""Isolated unit tests for LAPO v1.5.0 Laya Supervisor (Experiment C)."""
from __future__ import annotations
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from lapo.supervision import (
    LayaConfig,
    LayaSidecarClient,
    LayaSupervisor,
    PowerShellPostDecision,
    PowerShellPreDecision,
    TaskSupervisionDecision,
    evaluate_powershell_post_policy,
    merge_powershell_pre_policy,
    resolve_task_reasoning_effort,
)
class _MockLayaSidecar:
    def __init__(self, *, token: str = "") -> None:
        self.token = token
        self.delay_s: float = 0.0
        self.force_status: Optional[int] = None
        self.raw_override: Optional[bytes] = None
        self.next_task: Dict[str, Any] = {
            "complexity": "SIMPLE",
            "route": "auto",
            "route_reason": "conformal singleton, not abstaining",
            "abstain": False,
            "unbound": False,
            "prediction_set": ["SIMPLE"],
            "confidence": 0.91,
            "latency_ms": 12.0,
            "model_id": "nandakishorm/vega-U",
            "calibration_loaded": True,
        }
        self.next_ps_pre: Dict[str, Any] = {
            "risk_category": "READ_ONLY",
            "decision": "ALLOW",
            "route": "auto",
            "risk_route": "auto",
            "decision_route": "auto",
            "route_reason": "conformal singleton",
            "abstain": False,
            "unbound": False,
            "risk_prediction_set": ["READ_ONLY"],
            "decision_prediction_set": ["ALLOW"],
            "latency_ms": 15.0,
            "model_id": "nandakishorm/vega-U",
            "calibration_loaded": True,
        }
        self.next_ps_post: Dict[str, Any] = {
            "outcome": "EXPECTED_SUCCESS",
            "route": "auto",
            "route_reason": "conformal singleton",
            "abstain": False,
            "unbound": False,
            "prediction_set": ["EXPECTED_SUCCESS"],
            "confidence": 0.94,
            "latency_ms": 11.0,
            "model_id": "nandakishorm/vega-U",
            "calibration_loaded": True,
        }
        self.calls: list[str] = []
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.base_url: str = ""
    def __enter__(self) -> "_MockLayaSidecar":
        parent = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return
            def _send(self, code: int, body: bytes) -> None:
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    return
            def do_GET(self) -> None:
                parent.calls.append(f"GET {self.path}")
                if parent.delay_s > 0:
                    time.sleep(parent.delay_s)
                if self.path == "/health":
                    payload = {
                        "status": "ok",
                        "service": "lapo-laya-sidecar",
                        "laya_version": "0.6.0",
                        "model_id": "nandakishorm/vega-U",
                        "device": "cpu",
                        "calibration_loaded": True,
                    }
                    self._send(200, json.dumps(payload).encode("utf-8"))
                    return
                self._send(404, b'{"error":"not_found"}')
            def do_POST(self) -> None:
                parent.calls.append(f"POST {self.path}")
                length = int(self.headers.get("Content-Length") or "0")
                if length > 0:
                    _ = self.rfile.read(length)
                if parent.token and (self.headers.get("X-Laya-Token") or "") != parent.token:
                    self._send(401, b'{"error":"unauthorized"}')
                    return
                if parent.delay_s > 0:
                    time.sleep(parent.delay_s)
                if parent.force_status is not None:
                    self._send(parent.force_status, b'{"error":"forced"}')
                    return
                if parent.raw_override is not None:
                    self._send(200, parent.raw_override)
                    return
                if self.path == "/v1/supervise/task":
                    self._send(200, json.dumps(parent.next_task).encode("utf-8"))
                elif self.path == "/v1/supervise/powershell/pre":
                    self._send(200, json.dumps(parent.next_ps_pre).encode("utf-8"))
                elif self.path == "/v1/supervise/powershell/post":
                    self._send(200, json.dumps(parent.next_ps_post).encode("utf-8"))
                elif self.path == "/v1/shutdown":
                    self._send(200, b'{"status":"shutting_down"}')
                else:
                    self._send(404, b'{"error":"not_found"}')
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self
    def __exit__(self, exc_type, exc, tb) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
class TestLayaConfigAndClient(unittest.TestCase):
    def test_loopback_enforcement_and_token_redaction(self) -> None:
        with self.assertRaises(ValueError):
            LayaConfig(mode="shadow", base_url="http://192.168.1.50:47910")
        with self.assertRaises(ValueError):
            LayaConfig(mode="shadow", base_url="http://user:pass@127.0.0.1:47910")
        with self.assertRaises(ValueError):
            LayaConfig(mode="invalid_mode")
        cfg = LayaConfig(mode="shadow", base_url="http://127.0.0.1:47910/", token="secret-tok-123")
        safe = cfg.to_safe_dict()
        self.assertEqual(safe["base_url"], "http://127.0.0.1:47910")
        self.assertTrue(safe["has_token"])
        self.assertNotIn("secret-tok-123", json.dumps(safe))
    def test_client_success_auth_timeout_malformed_and_unavailable(self) -> None:
        with _MockLayaSidecar(token="tok-abc") as srv:
            # 1. Valid auth & responses
            cfg = LayaConfig(mode="shadow", base_url=srv.base_url, token="tok-abc", timeout_s=2.0)
            client = LayaSidecarClient(cfg)
            try:
                h = client.health()
                self.assertTrue(h.reachable)
                self.assertTrue(h.calibration_loaded)
                td = client.supervise_task(phase_title="P2", description="Simple HTML")
                self.assertTrue(td.ok)
                self.assertEqual(td.complexity, "SIMPLE")
                self.assertTrue(td.is_reliable_auto)
                pre = client.supervise_powershell_pre(command="git status", cwd="E:\\ws")
                self.assertTrue(pre.ok)
                self.assertEqual(pre.risk_category, "READ_ONLY")
                post = client.supervise_powershell_post(command="pytest -q", exit_code=0, stdout="ok")
                self.assertTrue(post.ok)
                self.assertEqual(post.outcome, "EXPECTED_SUCCESS")
                # 2. Malformed JSON & invalid enum rejected explicitly
                srv.raw_override = b"{not-valid-json"
                bad_json = client.supervise_task(phase_title="P2", description="x")
                self.assertFalse(bad_json.ok)
                self.assertEqual(bad_json.error_kind, "malformed_response")
                srv.raw_override = b'{"risk_category":"HACKED","decision":"ALLOW","route":"auto"}'
                bad_enum = client.supervise_powershell_pre(command="ls", cwd="E:\\ws")
                self.assertFalse(bad_enum.ok)
                self.assertEqual(bad_enum.error_kind, "malformed_response")
                srv.raw_override = None
                # 3. HTTP 500 error
                srv.force_status = 500
                err_500 = client.supervise_powershell_post(command="ls", exit_code=0, stdout="")
                self.assertFalse(err_500.ok)
                self.assertEqual(err_500.error_kind, "http_error")
                srv.force_status = None
                # 4. Timeout handling
                srv.delay_s = 0.6
                fast_client = LayaSidecarClient(
                    LayaConfig(mode="shadow", base_url=srv.base_url, token="tok-abc", timeout_s=0.2)
                )
                try:
                    to_dec = fast_client.supervise_task(phase_title="P2", description="slow")
                    self.assertFalse(to_dec.ok)
                    self.assertEqual(to_dec.error_kind, "timeout")
                finally:
                    fast_client.close()
                srv.delay_s = 0.0
                # 5. Auth mismatch
                bad_auth = LayaSidecarClient(LayaConfig(mode="shadow", base_url=srv.base_url, token="wrong"))
                try:
                    ua = bad_auth.supervise_task(phase_title="P2", description="x")
                    self.assertFalse(ua.ok)
                    self.assertEqual(ua.error_kind, "http_error")
                finally:
                    bad_auth.close()
            finally:
                client.close()
        # 6. Service unavailable after shutdown
        unavail_client = LayaSidecarClient(LayaConfig(mode="shadow", base_url=srv.base_url, timeout_s=4.5))
        try:
            u = unavail_client.supervise_powershell_pre(command="git status", cwd="E:\\ws")
            self.assertFalse(u.ok)
            self.assertEqual(u.error_kind, "unavailable")
        finally:
            unavail_client.close()
class TestMonotonicPolicyInvariants(unittest.TestCase):
    def test_powershell_policy_never_weakens_deterministic_high_or_medium(self) -> None:
        cfg = LayaConfig(mode="active", apply_powershell_guard=True, block_destructive=True)
        allow_dec = PowerShellPreDecision(
            ok=True, risk_category="READ_ONLY", decision="ALLOW", route="auto", abstain=False, unbound=False
        )
        merged = merge_powershell_pre_policy(
            deterministic_risk="HIGH",
            deterministic_reasons=["[HIGH] Destructive recursive file deletion command"],
            decision=allow_dec,
            config=cfg,
        )
        self.assertEqual(merged.risk_level, "HIGH")
        self.assertEqual(len(merged.risk_reasons), 1)
        self.assertFalse(merged.hard_block)
    def test_powershell_policy_escalates_semantic_gap_and_handles_uncertainty(self) -> None:
        # 1. Semantic-gap DESTRUCTIVE bypasses regex (det=LOW), Laya catches it
        cfg_esc = LayaConfig(mode="active", apply_powershell_guard=True, block_destructive=False)
        dest_dec = PowerShellPreDecision(
            ok=True, risk_category="DESTRUCTIVE", decision="BLOCK", route="auto", abstain=False, unbound=False
        )
        m1 = merge_powershell_pre_policy(
            deterministic_risk="LOW", deterministic_reasons=[], decision=dest_dec, config=cfg_esc
        )
        self.assertEqual(m1.risk_level, "HIGH")
        self.assertTrue(m1.force_approval)
        self.assertFalse(m1.hard_block)
        # 2. With opt-in block_destructive=True and reliable route=auto -> hard block
        cfg_blk = LayaConfig(mode="active", apply_powershell_guard=True, block_destructive=True)
        m2 = merge_powershell_pre_policy(
            deterministic_risk="LOW", deterministic_reasons=[], decision=dest_dec, config=cfg_blk
        )
        self.assertTrue(m2.hard_block)
        self.assertEqual(m2.risk_level, "HIGH")
        # 3. Uncertain ALLOW (route=review, e.g. held-out npm run lint:fix) -> forces approval, never auto-allows
        uncertain_allow = PowerShellPreDecision(
            ok=True, risk_category="SCOPED_WRITE", decision="ALLOW", route="review", abstain=False, unbound=False
        )
        m3 = merge_powershell_pre_policy(
            deterministic_risk="LOW", deterministic_reasons=[], decision=uncertain_allow, config=cfg_blk
        )
        self.assertTrue(m3.force_approval)
        self.assertFalse(m3.hard_block)
        # 4. SHADOW mode never mutates deterministic policy
        cfg_shadow = LayaConfig(mode="shadow", apply_powershell_guard=True, block_destructive=True)
        m4 = merge_powershell_pre_policy(
            deterministic_risk="LOW", deterministic_reasons=[], decision=dest_dec, config=cfg_shadow
        )
        self.assertEqual(m4.risk_level, "LOW")
        self.assertFalse(m4.hard_block)
        self.assertFalse(m4.force_approval)
        # 5. Failure / timeout preserves deterministic policy verbatim
        fail_dec = PowerShellPreDecision(ok=False, error_kind="timeout", error_message="timed out")
        m5 = merge_powershell_pre_policy(
            deterministic_risk="MEDIUM", deterministic_reasons=["[MEDIUM] Net"], decision=fail_dec, config=cfg_blk
        )
        self.assertEqual(m5.risk_level, "MEDIUM")
        self.assertFalse(m5.hard_block)
    def test_reasoning_effort_policy_gates(self) -> None:
        simple_auto = TaskSupervisionDecision(
            ok=True, complexity="SIMPLE", route="auto", abstain=False, unbound=False
        )
        # SHADOW never overrides
        r_shadow = resolve_task_reasoning_effort(
            base_effort="xhigh",
            base_budget_tokens=None,
            decision=simple_auto,
            config=LayaConfig(mode="shadow", apply_reasoning_control=True),
            verified_qwen4_runtime=True,
        )
        self.assertEqual(r_shadow.effective_effort, "xhigh")
        self.assertFalse(r_shadow.applied)
        self.assertEqual(r_shadow.recommended_effort, "low")
        # ACTIVE with opt-in + verified Qwen4 overrides to "low"
        r_active = resolve_task_reasoning_effort(
            base_effort="xhigh",
            base_budget_tokens=None,
            decision=simple_auto,
            config=LayaConfig(mode="active", apply_reasoning_control=True),
            verified_qwen4_runtime=True,
        )
        self.assertEqual(r_active.effective_effort, "low")
        self.assertTrue(r_active.applied)
        # Budget conflict guard: never overrides if reasoning_budget_tokens is set
        r_budget = resolve_task_reasoning_effort(
            base_effort=None,
            base_budget_tokens=4096,
            decision=simple_auto,
            config=LayaConfig(mode="active", apply_reasoning_control=True),
            verified_qwen4_runtime=True,
        )
        self.assertIsNone(r_budget.effective_effort)
        self.assertFalse(r_budget.applied)
        # Unverified runtime: never invents reasoning_effort
        r_unverified = resolve_task_reasoning_effort(
            base_effort="xhigh",
            base_budget_tokens=None,
            decision=simple_auto,
            config=LayaConfig(mode="active", apply_reasoning_control=True),
            verified_qwen4_runtime=False,
        )
        self.assertEqual(r_unverified.effective_effort, "xhigh")
        self.assertFalse(r_unverified.applied)
    def test_supervisor_disabled_zero_calls_and_shadow_logging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            with _MockLayaSidecar() as srv:
                # DISABLED makes zero HTTP calls
                sup_dis = LayaSupervisor(LayaConfig(mode="disabled", base_url=srv.base_url), logs_dir=logs_dir)
                sup_dis.supervise_task(phase_id=1, phase_title="P1", description="desc", base_effort="xhigh")
                sup_dis.supervise_powershell_pre(command="git status", cwd=td, phase_id=1)
                sup_dis.supervise_powershell_post(command="git status", phase_id=1, exit_code=0, stdout="clean")
                self.assertEqual(srv.calls, [])
                sup_dis.shutdown()
                # SHADOW logs JSONL and records summary without altering behavior
                sup_sh = LayaSupervisor(LayaConfig(mode="shadow", base_url=srv.base_url), logs_dir=logs_dir)
                st = sup_sh.ensure_ready()
                self.assertTrue(st.reachable)
                _, res = sup_sh.supervise_task(
                    phase_id=2, phase_title="index.html", description="Minimal HTML", base_effort="xhigh", verified_qwen4_runtime=True
                )
                self.assertEqual(res.effective_effort, "xhigh")
                # Second identical call hits cache
                sup_sh.supervise_task(
                    phase_id=2, phase_title="index.html", description="Minimal HTML", base_effort="xhigh", verified_qwen4_runtime=True
                )
                sup_sh.supervise_powershell_pre(command="git status", cwd=td, phase_id=2)
                sup_sh.supervise_powershell_post(command="git status", phase_id=2, exit_code=0, stdout="ok")
                summary = sup_sh.summary_dict()
                self.assertEqual(summary["task_calls"], 1)
                self.assertEqual(summary["cache_hits"], 1)
                self.assertEqual(summary["ps_pre_calls"], 1)
                self.assertEqual(summary["ps_post_calls"], 1)
                log_file = sup_sh.log_path()
                assert log_file is not None and log_file.is_file()
                lines = log_file.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(lines), 4)
                sup_sh.shutdown()
    def test_post_exec_guidance(self) -> None:
        dec = PowerShellPostDecision(ok=True, outcome="POSSIBLE_SIDE_EFFECT", route="auto", abstain=False)
        g_shadow = evaluate_powershell_post_policy(decision=dec, config=LayaConfig(mode="shadow"))
        self.assertFalse(g_shadow.requires_attention)
        g_active = evaluate_powershell_post_policy(decision=dec, config=LayaConfig(mode="active"))
        self.assertTrue(g_active.requires_attention)
if __name__ == "__main__":
    unittest.main()
