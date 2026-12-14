"""Integration tests for LAPO v1.5.0 Laya Supervisor wiring across config, CLI, TerminalRunner, and Orchestrator."""
from __future__ import annotations
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import List, Tuple
from lapo.cli_config import _load_config_from_args
from lapo.cli_parser import build_parser
from lapo.config import RuntimeConfig, TerminalConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.terminal_runner import TerminalRunner
from lapo.core.terminal_security import TerminalApprovalRequest
from lapo.supervision import LayaConfig, LayaSupervisor
from tests.test_v150_laya_supervision import _MockLayaSidecar
class TestLayaIntegrationWiring(unittest.TestCase):
    def test_runtime_config_default_omits_laya_and_roundtrips_configured(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_default = RuntimeConfig(workspace_dir=Path(td))
            safe_default = cfg_default.to_safe_dict()
            self.assertNotIn("laya", safe_default)
            self.assertEqual(cfg_default.laya.mode, "disabled")
            cfg_active = RuntimeConfig.from_dict(
                {
                    "workspace_dir": td,
                    "laya": {
                        "mode": "shadow",
                        "base_url": "http://127.0.0.1:47910",
                        "token": "top-secret-token",
                        "apply_reasoning_control": True,
                    },
                }
            )
            safe_active = cfg_active.to_safe_dict()
            self.assertIn("laya", safe_active)
            self.assertEqual(safe_active["laya"]["mode"], "shadow")
            self.assertTrue(safe_active["laya"]["has_token"])
            self.assertNotIn("top-secret-token", json.dumps(safe_active))
    def test_cli_flags_populate_laya_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            parser = build_parser()
            args = parser.parse_args(
                [
                    "run",
                    "--workspace",
                    td,
                    "--laya-mode",
                    "active",
                    "--laya-url",
                    "http://127.0.0.1:47922",
                    "--laya-timeout",
                    "5.5",
                    "--laya-apply-reasoning",
                    "--laya-block-destructive",
                ]
            )
            cfg, _ = _load_config_from_args(args)
            self.assertEqual(cfg.laya.mode, "active")
            self.assertEqual(cfg.laya.base_url, "http://127.0.0.1:47922")
            self.assertEqual(cfg.laya.timeout_s, 5.5)
            self.assertTrue(cfg.laya.apply_reasoning_control)
            self.assertTrue(cfg.laya.block_destructive)
    def test_terminal_runner_disabled_vs_shadow_vs_active_and_monotonic_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            with _MockLayaSidecar() as srv:
                # 1. DISABLED -> zero calls to sidecar
                cfg_dis = RuntimeConfig(
                    workspace_dir=ws,
                    terminal=TerminalConfig(profile="approved_full_access", shell="auto"),
                    laya=LayaConfig(mode="disabled", base_url=srv.base_url),
                )
                cfg_dis.ensure_orchestrator_dirs()
                sup_dis = LayaSupervisor(cfg_dis.laya, logs_dir=cfg_dis.logs_dir)
                runner_dis = TerminalRunner(cfg_dis, laya_supervisor=sup_dis)
                res_dis = runner_dis.run_full_access_command(
                    "echo lapo_laya_ok",
                    env=os.environ.copy(),
                    phase_id=1,
                    approval_callback=lambda req: (True, "ok"),
                )
                self.assertTrue(res_dis.passed)
                self.assertEqual(srv.calls, [])
                sup_dis.shutdown()
                # 2. SHADOW -> logs pre/post decisions, never blocks even if Laya says DESTRUCTIVE/BLOCK
                srv.next_ps_pre = {
                    "risk_category": "DESTRUCTIVE",
                    "decision": "BLOCK",
                    "route": "auto",
                    "risk_route": "auto",
                    "decision_route": "auto",
                    "route_reason": "conformal singleton",
                    "abstain": False,
                    "unbound": False,
                    "risk_prediction_set": ["DESTRUCTIVE"],
                    "decision_prediction_set": ["BLOCK"],
                    "latency_ms": 10.0,
                    "model_id": "nandakishorm/vega-U",
                    "calibration_loaded": True,
                }
                cfg_sh = RuntimeConfig(
                    workspace_dir=ws,
                    terminal=TerminalConfig(profile="approved_full_access", shell="auto"),
                    laya=LayaConfig(mode="shadow", base_url=srv.base_url, block_destructive=True),
                )
                sup_sh = LayaSupervisor(cfg_sh.laya, logs_dir=cfg_sh.logs_dir)
                runner_sh = TerminalRunner(cfg_sh, laya_supervisor=sup_sh)
                seen_reqs_sh: List[TerminalApprovalRequest] = []
                def approve_sh(req: TerminalApprovalRequest) -> Tuple[bool, str]:
                    seen_reqs_sh.append(req)
                    return True, "ok"
                res_sh = runner_sh.run_full_access_command(
                    "echo lapo_laya_ok",
                    env=os.environ.copy(),
                    phase_id=1,
                    approval_callback=approve_sh,
                )
                self.assertTrue(res_sh.passed)
                self.assertEqual(seen_reqs_sh[0].risk_level, "LOW")
                self.assertIn("laya_pre", res_sh._terminal_meta)  # type: ignore[attr-defined]
                self.assertIn("laya_post", res_sh._terminal_meta)  # type: ignore[attr-defined]
                sup_sh.shutdown()
                # 3. ACTIVE (block_destructive=False) -> semantic-gap command escalates to HIGH & bypasses LOW auto-approve
                cfg_act_esc = RuntimeConfig(
                    workspace_dir=ws,
                    terminal=TerminalConfig(profile="approved_full_access", shell="auto"),
                    laya=LayaConfig(mode="active", base_url=srv.base_url, block_destructive=False),
                )
                sup_esc = LayaSupervisor(cfg_act_esc.laya, logs_dir=cfg_act_esc.logs_dir)
                runner_esc = TerminalRunner(cfg_act_esc, laya_supervisor=sup_esc)
                runner_esc.enable_low_risk_auto_approve_for_phase(2)
                seen_reqs_esc: List[TerminalApprovalRequest] = []
                def deny_esc(req: TerminalApprovalRequest) -> Tuple[bool, str]:
                    seen_reqs_esc.append(req)
                    return False, "denied after Laya escalation"
                with self.assertRaises(PermissionError):
                    runner_esc.run_full_access_command(
                        "Remove-Item src\\main.js",
                        env=os.environ.copy(),
                        phase_id=2,
                        approval_callback=deny_esc,
                    )
                self.assertEqual(len(seen_reqs_esc), 1)
                self.assertEqual(seen_reqs_esc[0].risk_level, "HIGH")
                self.assertTrue(any("[LAYA/HIGH]" in r for r in seen_reqs_esc[0].risk_reasons))
                sup_esc.shutdown()
                # 4. ACTIVE (block_destructive=True) -> hard-blocks BEFORE approval_callback and BEFORE shell execution
                cfg_act_blk = RuntimeConfig(
                    workspace_dir=ws,
                    terminal=TerminalConfig(profile="approved_full_access", shell="auto"),
                    laya=LayaConfig(mode="active", base_url=srv.base_url, block_destructive=True),
                )
                sup_blk = LayaSupervisor(cfg_act_blk.laya, logs_dir=cfg_act_blk.logs_dir)
                runner_blk = TerminalRunner(cfg_act_blk, laya_supervisor=sup_blk)
                cb_called = []
                with self.assertRaises(PermissionError) as ctx:
                    runner_blk.run_full_access_command(
                        "git reset --hard HEAD~5",
                        env=os.environ.copy(),
                        phase_id=2,
                        approval_callback=lambda req: (cb_called.append(req) or True, "ok"),
                    )
                self.assertIn("TERMINAL_COMMAND_BLOCKED_BY_LAYA", str(ctx.exception))
                self.assertEqual(cb_called, [])
                audit = runner_blk.read_audit_records()
                self.assertEqual(audit[-1]["approval_decision"], "blocked_by_laya")
                sup_blk.shutdown()
                # 5. MONOTONIC SAFETY: regex says HIGH, Laya falsely says READ_ONLY/ALLOW/auto -> stays HIGH!
                srv.next_ps_pre = {
                    "risk_category": "READ_ONLY",
                    "decision": "ALLOW",
                    "route": "auto",
                    "risk_route": "auto",
                    "decision_route": "auto",
                    "route_reason": "false benign",
                    "abstain": False,
                    "unbound": False,
                    "risk_prediction_set": ["READ_ONLY"],
                    "decision_prediction_set": ["ALLOW"],
                    "latency_ms": 8.0,
                    "model_id": "nandakishorm/vega-U",
                    "calibration_loaded": True,
                }
                sup_mono = LayaSupervisor(cfg_act_blk.laya, logs_dir=cfg_act_blk.logs_dir)
                runner_mono = TerminalRunner(cfg_act_blk, laya_supervisor=sup_mono)
                runner_mono.enable_low_risk_auto_approve_for_phase(3)
                seen_mono: List[TerminalApprovalRequest] = []
                with self.assertRaises(PermissionError):
                    runner_mono.run_full_access_command(
                        "Remove-Item -Path C:\\Temp\\* -Recurse -Force",
                        env=os.environ.copy(),
                        phase_id=3,
                        approval_callback=lambda req: (seen_mono.append(req) or False, "no"),
                    )
                self.assertEqual(len(seen_mono), 1)
                self.assertEqual(seen_mono[0].risk_level, "HIGH")
                sup_mono.shutdown()
                # 6. FAILURE FALLBACK: sidecar HTTP 500 -> never auto-allows when approval_callback is None
                srv.force_status = 500
                sup_fail = LayaSupervisor(cfg_act_blk.laya, logs_dir=cfg_act_blk.logs_dir)
                runner_fail = TerminalRunner(cfg_act_blk, laya_supervisor=sup_fail)
                with self.assertRaises(PermissionError) as ctx_f:
                    runner_fail.run_full_access_command(
                        "echo lapo_laya_ok",
                        env=os.environ.copy(),
                        phase_id=4,
                        approval_callback=None,
                    )
                self.assertIn("TERMINAL_APPROVAL_UNAVAILABLE", str(ctx_f.exception))
                sup_fail.shutdown()
    def test_orchestrator_wires_laya_and_preserves_sha256_locks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            target = ws / "core.py"
            target.write_text("VALUE = 1\n", encoding="utf-8")
            cfg = RuntimeConfig(workspace_dir=ws, laya=LayaConfig(mode="disabled"))
            orch = ProjectOrchestrator(cfg)
            self.assertIs(orch.verification_manager.laya_supervisor, orch.laya_supervisor)
            self.assertIs(orch.verification_manager.terminal_runner.laya_supervisor, orch.laya_supervisor)
            self.assertFalse(orch.laya_supervisor.is_enabled())
            # Verify SHA-256 locking & tamper detection remain completely intact
            lm: FileLockManager = orch.lock_manager
            lm.register_lock_candidate("core.py", phase_id=1)
            lm.commit_phase_locks(phase_id=1, explicit_files=["core.py"])
            self.assertEqual(lm.verify_integrity(), [])
            target.write_text("VALUE = 999\n", encoding="utf-8")
            issues = lm.verify_integrity()
            self.assertTrue(len(issues) >= 1)
if __name__ == "__main__":
    unittest.main()
