"""Release-readiness unit tests for LAPO v1.5.0 (Strata SSE keep-alive, CLI, Laya cache & GUI)."""
from __future__ import annotations
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock
import lapo
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.cli_config import CliEventPrinter, _load_config_from_args
from lapo.cli_parser import build_parser
from lapo.config import RuntimeConfig, UserSettings
from lapo.events import EventType, OrchestratorEvent
from lapo.supervision.models import (
    LayaConfig,
    PowerShellPostDecision,
    PowerShellPreDecision,
)
from lapo.supervision.supervisor import LayaSupervisor, _extract_task_excerpt
class TestV150ReleaseReadiness(unittest.TestCase):
    def test_version_is_150(self) -> None:
        self.assertEqual(lapo.__version__, "1.6.0")
    def test_extract_task_excerpt_focuses_on_phase_task_after_long_header(self) -> None:
        shared_header = "### PROJECT GOAL\n" + ("Shared architecture boilerplate. " * 90)
        prompt = (
            f"{shared_header}\n\n"
            "### PHASE 6 TASK\n"
            "Implement parametric petal geometry in src/flowerParts.js with curved BufferGeometry."
        )
        excerpt = _extract_task_excerpt(prompt, max_chars=1500)
        self.assertTrue(excerpt.startswith("### PHASE 6 TASK"))
        self.assertIn("src/flowerParts.js", excerpt)
    def test_cli_event_printer_adds_phase_badge(self) -> None:
        printer = CliEventPrinter(total_phases=9)
        buf = io.StringIO()
        with redirect_stdout(buf):
            printer(OrchestratorEvent(EventType.PHASE_CHANGED, "Active Phase 3/9: src/sceneSetup.js"))
            printer(OrchestratorEvent(EventType.LOG, "Streaming response..."))
            printer(OrchestratorEvent(EventType.PHASE_CHANGED, "Phase 3 accepted -> Transitioned to Phase 4: src/textures.js"))
            printer(OrchestratorEvent(EventType.STATUS, "Requesting model"))
        out = buf.getvalue()
        self.assertIn("[PHASE_CHANGED-P3/9]", out)
        self.assertIn("[LOG-P3/9] Streaming response...", out)
        self.assertIn("[STATUS-P4/9] Requesting model", out)
    def test_strata_adapter_handles_sse_leading_keepalive_comments(self) -> None:
        sse_payload = (
            ": keep-alive\n\n"
            ": keep-alive\n\n"
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"OK"},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}\n\n'
            "data: [DONE]\n\n"
        ).encode("utf-8")
        ctypes = ["text/event-stream", "text/plain"]
        class _SSEHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: object) -> None:
                return
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(length)
                ctype = ctypes.pop(0) if ctypes else "text/event-stream"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(sse_payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(sse_payload)
                self.wfile.flush()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _SSEHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = RuntimeConfig(
                    workspace_dir=Path(td),
                    api_base_url=f"http://127.0.0.1:{srv.server_port}/v1",
                    model_name="qwen4-test",
                    max_api_retries=1,
                )
                adapter = StrataAdapter(cfg)
                # 1. Live SSE stream path (Content-Type: text/event-stream + leading : keep-alive)
                res_live = adapter.chat_completion(
                    messages=[{"role": "user", "content": "hi"}],
                    max_tokens=32,
                    stream=True,
                )
                self.assertEqual(res_live.finish_reason, "stop")
                self.assertEqual(res_live.message.get("content"), "OK")
                # 2. Fallback SSE-in-body path (non-event-stream header + leading : keep-alive)
                res_fallback = adapter.chat_completion(
                    messages=[{"role": "user", "content": "hi again"}],
                    max_tokens=32,
                    stream=True,
                )
                self.assertEqual(res_fallback.finish_reason, "stop")
                self.assertEqual(res_fallback.message.get("content"), "OK")
        finally:
            srv.shutdown()
            srv.server_close()
    def test_laya_ps_pre_cache_and_skip_clean_ps_post(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            laya_cfg = LayaConfig(
                mode="active",
                apply_powershell_guard=True,
                skip_clean_ps_post=True,
            )
            sup = LayaSupervisor(laya_cfg, logs_dir=Path(td))
            sup.client.supervise_powershell_pre = MagicMock(
                return_value=PowerShellPreDecision(
                    ok=True, risk_category="SAFE", decision="ALLOW", latency_ms=120.0
                )
            )
            sup.client.supervise_powershell_post = MagicMock(
                return_value=PowerShellPostDecision(ok=True, outcome="success", latency_ms=90.0)
            )
            sup.supervise_powershell_pre(command="py -3.11 -m pytest -q", cwd=td, phase_id=1)
            sup.supervise_powershell_pre(command="py -3.11 -m pytest -q", cwd=td, phase_id=1)
            self.assertEqual(sup.client.supervise_powershell_pre.call_count, 1)
            dec_ok, guid_ok = sup.supervise_powershell_post(
                command="py -3.11 -m pytest -q", phase_id=1, exit_code=0, stdout="10 passed", stderr=""
            )
            self.assertTrue(dec_ok.ok)
            self.assertEqual(guid_ok.advisory_note, "fast_skip_clean_exit0")
            self.assertEqual(sup.client.supervise_powershell_post.call_count, 0)
            sup.supervise_powershell_post(
                command="py -3.11 -m pytest -q", phase_id=1, exit_code=1, stdout="1 failed", stderr="AssertionError"
            )
            self.assertEqual(sup.client.supervise_powershell_post.call_count, 1)
    def test_cli_flags_and_user_settings_laya_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            parser = build_parser()
            args = parser.parse_args(
                [
                    "run",
                    "--workspace",
                    td,
                    "--model",
                    "qwen4-test",
                    "--laya-mode",
                    "active",
                    "--laya-apply-reasoning",
                    "--laya-allow-certain-review",
                    "--laya-skip-clean-ps-post",
                ]
            )
            cfg, _ = _load_config_from_args(args)
            self.assertEqual(cfg.laya.mode, "active")
            self.assertTrue(cfg.laya.apply_reasoning_control)
            self.assertTrue(cfg.laya.allow_certain_review_effort)
            self.assertTrue(cfg.laya.skip_clean_ps_post)
            self.assertIn("Effort", cfg.laya.display_badge())
            us = UserSettings(
                default_laya=LayaConfig(
                    mode="active",
                    token="super-secret-token",
                    apply_reasoning_control=True,
                    allow_certain_review_effort=True,
                    skip_clean_ps_post=True,
                )
            )
            safe = us.to_safe_dict()
            self.assertNotIn("super-secret-token", json.dumps(safe))
            restored = UserSettings.from_dict(safe)
            self.assertEqual(restored.default_laya.mode, "active")
            self.assertEqual(restored.default_laya.token, "")
            self.assertTrue(restored.default_laya.allow_certain_review_effort)
            self.assertTrue(restored.default_laya.skip_clean_ps_post)
    def test_settings_dialog_laya_tab_roundtrip(self) -> None:
        try:
            import tkinter as tk
            from lapo.ui.settings_dialog import SettingsDialog
            from lapo.ui.window_config_helpers import default_project_settings_state
        except Exception as err:
            self.skipTest(f"Tkinter unavailable: {err}")
        try:
            root = tk.Tk()
            root.withdraw()
        except Exception as err:
            self.skipTest(f"Tk display unavailable: {err}")
        class _StubTheme:
            def style_toplevel(self, _w): pass
            def style_text_widget(self, _w): pass
        try:
            with tempfile.TemporaryDirectory() as td:
                state = default_project_settings_state(UserSettings())
                dlg = SettingsDialog(root, _StubTheme(), state, workspace_dir=Path(td), initial_tab=3)
                self.assertEqual(dlg.notebook.index("end"), 7)
                dlg.var_laya_mode.set("active")
                dlg.var_laya_apply_reasoning.set(True)
                dlg.var_laya_allow_certain_review.set(True)
                dlg.var_laya_skip_clean_ps_post.set(True)
                dlg.var_laya_eff_simple.set("low")
                collected = dlg._collect_and_validate()
                laya_res = collected["laya"]
                self.assertEqual(laya_res.mode, "active")
                self.assertTrue(laya_res.apply_reasoning_control)
                self.assertTrue(laya_res.allow_certain_review_effort)
                self.assertTrue(laya_res.skip_clean_ps_post)
                self.assertEqual(laya_res.effort_map["SIMPLE"], "low")
                dlg.destroy()
        finally:
            root.destroy()
if __name__ == "__main__":
    unittest.main()
