"""
Regression tests for LAPO v1.5.1 (SWE-bench Task 08 / mui__base-ui-2591):
- JSONC support in auto:json_validate (line/block comments, trailing commas, BOM, string safety).
- Strict JSON rejection of genuinely invalid JSON/JSONC and comments in runtime manifests (package.json).
- Read-only Phase 1 preservation: intermediate phases with zero modifications do not scan untouched repo files.
- Git-scoped auto-verification: untouched repository JSON/Python files are not spuriously re-validated.
"""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import lapo
from lapo.config import RuntimeConfig
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.phase_gate import execute_phase_completion_gate
from lapo.core.verification_manager import (
    VerificationManager,
    is_strict_json_only_path,
    strip_jsonc,
    validate_json_content,
)
from lapo.events import EventBus


def _init_git_repo(ws: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.email", "test@lapo.local"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.name", "LAPO Test"], cwd=str(ws), check=True)


def _git_commit_all(ws: Path, msg: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=str(ws), check=True)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(ws), check=True)


class TestV151JsoncAndPhase1Verification(unittest.TestCase):
    def test_version_is_1_5_1(self) -> None:
        self.assertEqual(lapo.__version__, "1.5.1")

    def test_jsonc_parser_handles_comments_trailing_commas_bom_and_urls(self) -> None:
        sample = (
            "\ufeff{\n"
            '  // Line comment at top\n'
            '  "$schema": "https://json.schemastore.org/tsconfig",\n'
            '  "note": "keep /* block */ and // slash and trailing, ] inside strings",\n'
            '  /* Multi-line\n'
            '     block comment */\n'
            '  "compilerOptions": {\n'
            '    "strict": true,\n'
            '    "lib": ["ES2022", "DOM",],\n'
            "  },\n"
            "}\n"
        )
        fmt = validate_json_content(sample, allow_jsonc=True)
        self.assertEqual(fmt, "JSONC")
        parsed = json.loads(strip_jsonc(sample))
        self.assertEqual(parsed["$schema"], "https://json.schemastore.org/tsconfig")
        self.assertEqual(
            parsed["note"],
            "keep /* block */ and // slash and trailing, ] inside strings",
        )
        self.assertEqual(parsed["compilerOptions"]["lib"], ["ES2022", "DOM"])

    def test_jsonc_parser_rejects_malformed_jsonc_and_strict_manifest_comments(self) -> None:
        with self.assertRaises(ValueError):
            validate_json_content('{"a": 1 /* unterminated}', allow_jsonc=True)

        for bad in ("[,]", "{,}", "[1,,]", '{"a": 1,,}', '{"a": }', "// only comment"):
            with self.assertRaises(Exception, msg=f"Should reject malformed input: {bad}"):
                validate_json_content(bad, allow_jsonc=True)

        self.assertTrue(is_strict_json_only_path("package.json"))
        self.assertTrue(is_strict_json_only_path("packages/react/package.json"))
        self.assertFalse(is_strict_json_only_path("packages/react/tsconfig.build.json"))
        with self.assertRaises(json.JSONDecodeError):
            validate_json_content('{ // invalid in package.json\n "name": "demo" }', allow_jsonc=False)

    def test_task08_mui_base_ui_phase1_readonly_passes_without_touching_repo_files(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            _init_git_repo(ws)
            jsonc_files = {
                ".vscode/extensions.json": '{ // VSCode recs\n  "recommendations": ["dbaeumer.vscode-eslint",]\n}\n',
                ".vscode/settings.json": '{\n  /* Workspace settings */\n  "editor.formatOnSave": true,\n}\n',
                "docs/tsconfig.json": '{\n  // Docs TS config\n  "extends": "../tsconfig.json",\n}\n',
                "examples/vite-css/tsconfig.app.json": '{\n  /* App config */\n  "compilerOptions": { "jsx": "react-jsx", },\n}\n',
                "examples/vite-css/tsconfig.node.json": '{\n  // Node config\n  "include": ["vite.config.ts",],\n}\n',
                "packages/react/tsconfig.build.json": '{\n  // Build config\n  "compilerOptions": { "composite": true, },\n}\n',
                "packages/utils/tsconfig.build.json": '{\n  // Utils config\n  "compilerOptions": { "declaration": true, },\n}\n',
            }
            for rel, content in jsonc_files.items():
                p = ws / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            bad_fixture = ws / "fixtures" / "invalid_syntax.json"
            bad_fixture.parent.mkdir(parents=True, exist_ok=True)
            bad_fixture.write_text('{"intentionally": broken}', encoding="utf-8")
            (ws / "package.json").write_text('{"name": "base-ui-sim", "private": true}\n', encoding="utf-8")
            _git_commit_all(ws, "base commit with pre-existing JSONC and test fixture")

            cfg = RuntimeConfig(workspace_dir=ws, unattended_auto_verify=True)
            cfg.ensure_orchestrator_dirs()
            orch = ProjectOrchestrator(cfg)
            orch.phase_manager.create_plan(
                [
                    {"name": "Investigate & Diagnose", "prompt": "Read-only diagnosis", "verification_commands": []},
                    {"name": "Implement Fix", "prompt": "Modify code", "verification_commands": []},
                    {"name": "Verify", "prompt": "Final verification", "verification_commands": []},
                ]
            )
            gate1 = execute_phase_completion_gate(
                orch,
                {"summary": "Diagnosed root cause in useNumberFieldButton.ts without modifying any files."},
            )
            self.assertTrue(gate1["accepted"], f"Phase 1 should pass in read-only mode: {gate1}")
            self.assertEqual(gate1["locked_files"], [])
            self.assertEqual(orch.phase_manager.get_active_phase().id, 2)
            p1_hist = orch.phase_manager.get_phase_by_id(1).verification_history[-1]
            p1_cmds = [c["command"] for c in p1_hist["command_results"]]
            self.assertEqual(p1_cmds, ["auto:workspace_sanity"])
            self.assertIn("read-only safe", p1_hist["command_results"][0]["stdout"])
            git_st = subprocess.check_output(["git", "status", "--porcelain"], cwd=str(ws), text=True)
            touched_repo_files = [
                ln for ln in git_st.splitlines()
                if ".orchestrator" not in ln
            ]
            self.assertEqual(touched_repo_files, [])

    def test_direct_auto_verify_validates_modified_jsonc_and_rejects_broken_json(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "tsconfig.json").write_text(
                '{\n  // Valid JSONC\n  "compilerOptions": { "target": "ES2022", },\n}\n',
                encoding="utf-8",
            )
            (ws / "settings.jsonc").write_text(
                '{\n  /* JSONC ext */\n  "theme": "dark",\n}\n',
                encoding="utf-8",
            )
            (ws / "broken.json").write_text('{"missing_value": }\n', encoding="utf-8")
            (ws / "package.json").write_text('{ // comment not allowed in package.json\n "name": "x"}\n', encoding="utf-8")
            cfg = RuntimeConfig(workspace_dir=ws, unattended_auto_verify=True)
            cfg.ensure_orchestrator_dirs()
            vm = VerificationManager(cfg, event_bus=EventBus())
            ok_suite = vm.run_auto_verification(
                2,
                modified_files=["tsconfig.json", "settings.jsonc"],
                is_final_phase=False,
            )
            self.assertEqual(ok_suite.status, "passed")
            self.assertEqual(len(ok_suite.command_results), 2)
            self.assertIn("Valid JSONC", ok_suite.command_results[0].stdout)
            self.assertIn("Valid JSONC", ok_suite.command_results[1].stdout)
            bad_suite = vm.run_auto_verification(
                2,
                modified_files=["broken.json"],
                is_final_phase=False,
            )
            self.assertEqual(bad_suite.status, "failed")
            pkg_suite = vm.run_auto_verification(
                2,
                modified_files=["package.json"],
                is_final_phase=False,
            )
            self.assertEqual(pkg_suite.status, "failed")

    def test_non_git_intermediate_phase1_readonly_does_not_scan_unrelated_files(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "unrelated_broken.json").write_text("{not valid json", encoding="utf-8")
            cfg = RuntimeConfig(workspace_dir=ws, unattended_auto_verify=True)
            cfg.ensure_orchestrator_dirs()
            vm = VerificationManager(cfg, event_bus=EventBus())
            suite = vm.run_auto_verification(1, modified_files=[], is_final_phase=False)
            self.assertEqual(suite.status, "passed")
            self.assertEqual([c.command for c in suite.command_results], ["auto:workspace_sanity"])


if __name__ == "__main__":
    unittest.main()
