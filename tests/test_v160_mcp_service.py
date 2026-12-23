"""
Core unit & security tests for LAPO v1.6.0 MCP Service layer.
Runs in LAPO's main environment (Python >= 3.10) WITHOUT requiring the optional `mcp` SDK.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import lapo
from lapo.config import RuntimeConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.phase_manager import PhaseManager
from lapo.mcp.service import LAPO_MCP_CONTRACT_VERSION, MCP_V160_TOOL_NAMES, LapoMcpService


def _seed_workspace(ws: Path) -> RuntimeConfig:
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "math_ops.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (ws / "test_math_ops.py").write_text(
        "import unittest\nfrom src.math_ops import add\n"
        "class T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
    )
    (ws / "user_request.json").write_text('{"instruction": "hidden"}', encoding="utf-8")
    cfg = RuntimeConfig(workspace_dir=ws, unattended_auto_verify=True)
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan(
        [
            {
                "name": "Phase 1 Core",
                "prompt": "Build math_ops",
                "verification_commands": ["python -m unittest discover -v"],
            },
            {
                "name": "Phase 2 Polish",
                "prompt": "Final checks",
                "verification_commands": [],
            },
        ]
    )
    pm.record_modified_file("src/math_ops.py")
    lm = FileLockManager(cfg)
    lm.commit_phase_locks(phase_id=1, explicit_files=["src/math_ops.py"])
    cfg.usage_file.write_text(
        json.dumps(
            {
                "active_model": "qwen4-35b-a3b-gsq-rco-iq3_xxs",
                "engine_version": "0.1.79",
                "request_count": 12,
                "tool_call_count": 18,
                "error_count": 0,
                "prompt_tokens": 50000,
                "completion_tokens": 4200,
                "reasoning_tokens": 2100,
                "elapsed_seconds": 95.4,
                "api_key": "sk-should-be-redacted",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (cfg.reports_dir / "final_report.json").write_text(
        json.dumps({"status": "completed", "phases": [{"id": 1, "status": "in_progress"}]}),
        encoding="utf-8",
    )
    (cfg.reports_dir / "summary.md").write_text("# Report Summary\nAll green.\n", encoding="utf-8")
    return cfg


class TestV160McpService(unittest.TestCase):
    def test_version_and_python_requirement_preserved(self) -> None:
        self.assertEqual(lapo.__version__, "1.6.3")
        self.assertEqual(LAPO_MCP_CONTRACT_VERSION, "1.0")
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('requires-python = ">=3.10"', pyproject)
        self.assertEqual(
            MCP_V160_TOOL_NAMES,
            (
                "lapo_get_capabilities",
                "lapo_list_workspaces",
                "lapo_get_status",
                "lapo_get_phase_plan",
                "lapo_list_locks",
                "lapo_list_files",
                "lapo_read_file",
                "lapo_get_report",
                "lapo_get_usage",
                "lapo_run_checks",
                "lapo_write_file",
                "lapo_patch_file",
                "lapo_delete_file",
            ),
        )

    def test_readonly_queries_do_not_mutate_uninitialized_workspace(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "hello.txt").write_text("line1\nline2\n", encoding="utf-8")
            svc = LapoMcpService(ws)
            st = svc.get_status()
            self.assertFalse(st["orchestrator_initialized"])
            self.assertEqual(st["lapo_version"], "1.6.3")
            self.assertFalse(st["mcp_policy"]["write_tools_enabled"])
            self.assertFalse(svc.get_phase_plan()["exists"])
            self.assertEqual(svc.list_locks()["locked_count"], 0)
            self.assertFalse(svc.get_usage()["exists"])
            self.assertFalse(svc.get_report()["exists"])
            listed = svc.list_files(".")
            self.assertTrue(listed["ok"])
            self.assertIn("hello.txt", listed["entries"])
            read = svc.read_file("hello.txt")
            self.assertTrue(read["ok"])
            self.assertIn("1 | line1", read["content"])
            self.assertFalse((ws / ".orchestrator").exists(), "Read-only calls must not create .orchestrator")

    def test_all_eight_tools_and_security_boundaries(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            _seed_workspace(ws)
            svc = LapoMcpService(ws)

            # 1. Status
            st = svc.get_status()
            self.assertTrue(st["orchestrator_initialized"])
            self.assertEqual(st["session"]["active_phase_id"], 1)
            self.assertEqual(st["locks"]["locked_files_count"], 1)

            # 2. Phase plan
            plan = svc.get_phase_plan(include_prompts=False)
            self.assertTrue(plan["exists"])
            self.assertEqual(plan["total_phases"], 2)
            self.assertNotIn("prompt", plan["phases"][0])

            # 3. Locks + integrity
            locks = svc.list_locks(verify_integrity=True)
            self.assertEqual(locks["locked_count"], 1)
            self.assertTrue(locks["integrity_ok"])
            self.assertEqual(locks["locks"][0]["path"], "src/math_ops.py")

            # 4. List files (filters hidden/internal files)
            top = svc.list_files(".")
            self.assertTrue(top["ok"])
            self.assertNotIn(".orchestrator/", top["entries"])
            self.assertNotIn("user_request.json", top["entries"])
            rec = svc.list_files(".", recursive=True)
            self.assertTrue(rec["ok"])
            self.assertIn("src/math_ops.py", rec["entries"])
            self.assertNotIn("user_request.json", rec["entries"])

            # 5. Read file + path traversal protection
            rd = svc.read_file("src/math_ops.py", start_line=1, end_line=1)
            self.assertTrue(rd["ok"])
            self.assertIn("1 | def add(a, b):", rd["content"])
            trav = svc.read_file("../outside.txt")
            self.assertFalse(trav["ok"])
            orch_sec = svc.read_file(".orchestrator/usage.json")
            self.assertFalse(orch_sec["ok"])

            # 6. Get report + traversal protection
            rep_list = svc.get_report(list_only=True)
            names = {r["name"] for r in rep_list["available_reports"]}
            self.assertEqual(names, {"final_report.json", "summary.md"})
            rep_json = svc.get_report("final_report.json")
            self.assertTrue(rep_json["exists"])
            self.assertEqual(rep_json["content"]["status"], "completed")
            rep_md = svc.get_report("summary.md")
            self.assertEqual(rep_md["format"], "text")
            self.assertIn("All green.", rep_md["content"])
            rep_bad = svc.get_report("../usage.json")
            self.assertFalse(rep_bad["ok"])

            # 7. Get usage + secret redaction
            usage = svc.get_usage()
            self.assertTrue(usage["exists"])
            self.assertEqual(usage["summary"]["reasoning_tokens"], 2100)
            self.assertEqual(usage["usage"]["api_key"], "[REDACTED]")

            # 8. Run phase-configured checks (first run + cache hit + force_rerun)
            chk1 = svc.run_checks(phase_id=1)
            self.assertTrue(chk1["ok"])
            self.assertEqual(chk1["suite"]["status"], "passed")
            self.assertEqual(chk1["configured_commands"], ["python -m unittest discover -v"])
            chk2 = svc.run_checks(phase_id=1, force_rerun=False)
            self.assertTrue(chk2["ok"])
            self.assertIn("CACHE HIT", chk2["suite"]["command_results"][0]["stdout"])
            chk3 = svc.run_checks(phase_id=1, force_rerun=True)
            self.assertTrue(chk3["ok"])
            self.assertNotIn("CACHE HIT", chk3["suite"]["command_results"][0]["stdout"])
            missing_ph = svc.run_checks(phase_id=99)
            self.assertFalse(missing_ph["ok"])
            self.assertEqual(missing_ph["status"], "phase_not_found")

            # Policy enforcement: --read-only-only blocks run_checks
            ro_svc = LapoMcpService(ws, allow_checks=False)
            denied = ro_svc.run_checks()
            self.assertFalse(denied["ok"])
            self.assertEqual(denied["status"], "denied")


if __name__ == "__main__":
    unittest.main()
