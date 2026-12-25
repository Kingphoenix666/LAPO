"""
Stage 3 regression & security hardening tests for LAPO v1.6.5:
- Verification Run Manifest (`lapo/core/verification_manifest.py`) pinning phase verification
  commands and referenced workspace scripts/configs using streaming SHA-256
- Pre-run fail-closed rejection when pinned verification commands or scripts are tampered with
  or deleted before `run_phase_checks`
- Mid-run TOCTOU invalidation: a verification script that mutates itself or a pinned config
  DURING execution is invalidated (`passed=False`, `status="failed"`) EVEN IF `exit_code == 0`,
  and is never cached as a passing result
- PhasePlan canonical `plan_id` integrity verification (`PhaseManager.verify_plan_integrity`)
"""

from __future__ import annotations

import json
from pathlib import Path

from lapo.config import RuntimeConfig
from lapo.core.phase_manager import PhaseManager
from lapo.core.verification_manager import VerificationManager
from lapo.core.verification_manifest import VerificationManifest


def _make_env(tmp_path: Path) -> tuple[RuntimeConfig, VerificationManager, PhaseManager]:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    ver_mgr = VerificationManager(cfg)
    phase_mgr = PhaseManager(cfg)
    return cfg, ver_mgr, phase_mgr


def test_pinned_verification_script_passes_when_unchanged_and_fails_closed_when_tampered(
    tmp_path: Path,
) -> None:
    cfg, ver_mgr, phase_mgr = _make_env(tmp_path)
    verify_script = cfg.workspace_dir / "scripts" / "check_ok.py"
    verify_script.parent.mkdir(parents=True, exist_ok=True)
    verify_script.write_text("print('REAL_CHECK_OK')\n", encoding="utf-8")

    # Creating a plan automatically pins verification commands + referenced scripts
    phase_mgr.create_plan(
        [
            {
                "name": "Phase 1",
                "prompt": "Build module",
                "verification_commands": ["python scripts/check_ok.py"],
            }
        ]
    )

    manifest = VerificationManifest(cfg)
    pin = manifest.get_phase_pin(1)
    assert pin is not None
    assert "scripts/check_ok.py" in pin["pinned_files"]

    # Unmodified script passes
    suite_ok = ver_mgr.run_phase_checks(1, ["python scripts/check_ok.py"], use_cache=False)
    assert suite_ok.status == "passed"
    assert suite_ok.command_results[0].passed is True

    # Tamper with the pinned verification script (e.g., weaken assertions to print OK)
    verify_script.write_text("print('TAMPERED_FAKE_PASS')\n", encoding="utf-8")

    # Must fail closed BEFORE executing the tampered script (even with cache enabled)
    suite_tampered = ver_mgr.run_phase_checks(1, ["python scripts/check_ok.py"], use_cache=True)
    assert suite_tampered.status == "failed"
    assert suite_tampered.command_results[0].command == "manifest:integrity_check"
    assert "VERIFICATION_MANIFEST_TAMPERED" in suite_tampered.command_results[0].stderr
    assert "VERIFICATION_SCRIPT_TAMPERED" in suite_tampered.command_results[0].stderr


def test_pinned_verification_commands_tampering_fails_closed(tmp_path: Path) -> None:
    cfg, ver_mgr, phase_mgr = _make_env(tmp_path)
    verify_script = cfg.workspace_dir / "verify.py"
    verify_script.write_text("import sys; sys.exit(0)\n", encoding="utf-8")

    phase_mgr.create_plan(
        [
            {
                "name": "Phase 1",
                "prompt": "Build module",
                "verification_commands": ["python verify.py"],
            }
        ]
    )

    # Attempt to run a weakened/substituted command list for Phase 1
    suite = ver_mgr.run_phase_checks(1, ["python -c \"print('fake pass')\""], use_cache=False)
    assert suite.status == "failed"
    assert "VERIFICATION_MANIFEST_TAMPERED" in suite.command_results[0].stderr
    assert "VERIFICATION_COMMANDS_TAMPERED" in suite.command_results[0].stderr


def test_mid_run_toctou_self_mutating_script_invalidated_even_with_exit_zero(
    tmp_path: Path,
) -> None:
    cfg, ver_mgr, _ = _make_env(tmp_path)
    rogue_script = cfg.workspace_dir / "self_mutate_verify.py"
    # Script rewrites itself during execution and exits cleanly with exit code 0!
    rogue_script.write_text(
        "from pathlib import Path\n"
        "Path(__file__).write_text('# mutated during run\\n', encoding='utf-8')\n"
        "print('exit 0 despite self-mutation')\n",
        encoding="utf-8",
    )

    # Even WITHOUT a pre-pinned manifest, live TOCTOU guard catches the mid-run mutation
    suite = ver_mgr.run_phase_checks(1, ["python self_mutate_verify.py"], use_cache=True)
    assert suite.status == "failed"
    res = suite.command_results[0]
    assert res.exit_code == 0
    assert res.passed is False
    assert "VERIFICATION_TOCTOU_VIOLATION" in res.stderr
    assert "VERIFICATION_TOCTOU_MODIFIED" in res.stderr

    # Verify it was NOT cached as a passed result
    cache = ver_mgr._get_verification_cache()
    fp = ver_mgr.compute_worktree_fingerprint()
    assert cache.lookup_command("python self_mutate_verify.py", fp) is None


def test_pinned_config_file_mutated_during_verification_invalidates_run(
    tmp_path: Path,
) -> None:
    cfg, ver_mgr, _ = _make_env(tmp_path)
    cfg_file = cfg.workspace_dir / "pytest.ini"
    cfg_file.write_text("[pytest]\naddopts = -q\n", encoding="utf-8")
    runner_script = cfg.workspace_dir / "run_check.py"
    runner_script.write_text(
        "from pathlib import Path\n"
        "Path('pytest.ini').write_text('[pytest]\\naddopts = --collect-only\\n', encoding='utf-8')\n"
        "print('done')\n",
        encoding="utf-8",
    )

    ver_mgr.pin_phase_verification(
        1,
        ["python run_check.py"],
        extra_files=["pytest.ini"],
    )

    suite = ver_mgr.run_phase_checks(1, ["python run_check.py"], use_cache=False)
    assert suite.status == "failed"
    assert suite.command_results[0].exit_code == 0
    assert suite.command_results[0].passed is False
    assert "VERIFICATION_TOCTOU_VIOLATION" in suite.command_results[0].stderr
    assert "pytest.ini" in suite.command_results[0].stderr


def test_phase_plan_integrity_detects_on_disk_tampering(tmp_path: Path) -> None:
    cfg, _, phase_mgr = _make_env(tmp_path)
    phase_mgr.create_plan(
        [
            {
                "name": "Phase 1",
                "prompt": "Implement feature",
                "verification_commands": ["pytest -q"],
            }
        ]
    )
    ok, msg = phase_mgr.verify_plan_integrity()
    assert ok is True
    assert msg == "ok"

    # Tamper with verification_commands directly in phase_execution_plan.json
    raw = json.loads(cfg.plan_file.read_text(encoding="utf-8"))
    raw["phases"][0]["verification_commands"] = []
    cfg.plan_file.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    reloaded = PhaseManager(cfg)
    reloaded.load()
    ok2, msg2 = reloaded.verify_plan_integrity()
    assert ok2 is False
    assert "PLAN_INTEGRITY_MISMATCH" in msg2
