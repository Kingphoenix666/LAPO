"""Regression tests for LAPO v1.6.4:
- Configurable Vision max image dimension & JPEG quality
- Structured Executor Requests (`request_locked_file_edit`), Laya triage, policy & UI/MCP admin approval
- Hard terminal internal state guard blocking `.orchestrator/` & `.orchestrator/quarantine` tampering
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from PIL import Image

from lapo.config import RuntimeConfig, TerminalConfig
from lapo.core.executor_request_manager import ExecutorRequestManager
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.live_request_manager import LiveRequestManager
from lapo.core.multimodal import encode_image_for_vision
from lapo.core.terminal_runner import TerminalRunner
from lapo.core.terminal_security import is_protected_orchestrator_mutation
from lapo.core.verification_manager import VerificationManager
from lapo.mcp.identities import make_builtin_principal
from lapo.mcp.policies import BUILTIN_MCP_RULE_PRESETS
from lapo.mcp.service import LapoMcpService
from lapo.tools.workspace_tools import WorkspaceTools


def test_vision_custom_resize_and_quality(tmp_path: Path) -> None:
    img_path = tmp_path / "sheet.png"
    Image.new("RGB", (2400, 1200), color=(32, 96, 180)).save(img_path)

    res_640 = encode_image_for_vision(img_path, max_dim=640, jpeg_quality=70)
    assert res_640["resized"] is True
    assert max(res_640["width"], res_640["height"]) == 640

    res_orig = encode_image_for_vision(img_path, max_dim=0, jpeg_quality=85)
    assert res_orig["width"] == 2400
    assert res_orig["height"] == 1200


def test_runtime_config_validates_v164_fields(tmp_path: Path) -> None:
    cfg = RuntimeConfig(
        workspace_dir=tmp_path,
        vision_max_image_dim=1600,
        vision_jpeg_quality=75,
        executor_request_policy="auto_reject_ignorable",
    )
    safe = cfg.to_safe_dict()
    assert safe["vision_max_image_dim"] == 1600
    assert safe["vision_jpeg_quality"] == 75
    assert safe["executor_request_policy"] == "auto_reject_ignorable"

    reloaded = RuntimeConfig.from_dict(safe)
    assert reloaded.vision_max_image_dim == 1600
    assert reloaded.vision_jpeg_quality == 75
    assert reloaded.executor_request_policy == "auto_reject_ignorable"

    with pytest.raises(ValueError):
        RuntimeConfig(workspace_dir=tmp_path, vision_max_image_dim=4096)
    with pytest.raises(ValueError):
        RuntimeConfig(workspace_dir=tmp_path, vision_jpeg_quality=20)
    with pytest.raises(ValueError):
        RuntimeConfig(workspace_dir=tmp_path, executor_request_policy="invalid_policy")


def test_request_locked_file_edit_tool_and_approval_flow(tmp_path: Path) -> None:
    src_file = tmp_path / "src" / "main.js"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("export function restart() {}\n", encoding="utf-8")

    cfg = RuntimeConfig(workspace_dir=tmp_path, executor_request_policy="manual_approval")
    cfg.ensure_orchestrator_dirs()
    lock_mgr = FileLockManager(cfg)
    lock_mgr.commit_phase_locks(phase_id=19, explicit_files=["src/main.js"])
    req_mgr = ExecutorRequestManager(cfg)
    lrm = LiveRequestManager(cfg)
    ver_mgr = VerificationManager(cfg)

    tools = WorkspaceTools(
        config=cfg,
        lock_manager=lock_mgr,
        verification_manager=ver_mgr,
        executor_request_manager=req_mgr,
    )

    raw_out = tools.execute(
        "request_locked_file_edit",
        {
            "path": "src/main.js",
            "reason": "Pickups stay hidden after restart because taken flag is not reset (bug)",
            "severity": "blocking",
            "proposed_change": "Reset p.taken = false and p.mesh.visible = true in restart()",
        },
    )
    res = json.loads(raw_out)
    assert res["ok"] is True
    assert res["status"] == "pending"
    assert res["laya_triage"]["verdict"] == "actionable"
    assert req_mgr.pending_count() == 1

    approved = req_mgr.approve_request(
        res["request_id"],
        decided_by="user:gui",
        note="Verified restart bug",
        lock_manager=lock_mgr,
        live_request_manager=lrm,
    )
    assert approved.status == "approved"
    assert not lock_mgr.is_locked("src/main.js")
    assert any(item.path == "src/main.js" for item in lock_mgr.list_repair_queue())
    assert req_mgr.pending_count() == 0


def test_executor_request_auto_reject_ignorable_policy(tmp_path: Path) -> None:
    cfg = RuntimeConfig(workspace_dir=tmp_path, executor_request_policy="auto_reject_ignorable")
    cfg.ensure_orchestrator_dirs()
    req_mgr = ExecutorRequestManager(cfg)

    req, auto_rejected = req_mgr.submit_request(
        "src/scene.js",
        reason="Minor console deprecation warning cleanup only",
        severity="cosmetic",
        proposed_change="Cosmetic comment/warning polish",
        phase_id=20,
    )
    assert auto_rejected is True
    assert req.status == "rejected"
    assert req.laya_triage["verdict"] == "ignorable"
    assert req_mgr.pending_count() == 0


@pytest.mark.parametrize(
    "cmd",
    [
        "Copy-Item .orchestrator\\quarantine\\src\\main.js src\\main.js -Force",
        "node -e \"require('fs').writeFileSync('.orchestrator/locks.json', '{}')\"",
        "Remove-Item .orchestrator/repair_queue.json",
        "echo '{}' > .orchestrator/executor_requests.json",
    ],
)
def test_terminal_hard_blocks_orchestrator_tampering_even_in_trusted_mode(tmp_path: Path, cmd: str) -> None:
    blocked, reason = is_protected_orchestrator_mutation(cmd)
    assert blocked is True
    assert reason

    cfg = RuntimeConfig(
        workspace_dir=tmp_path,
        terminal=TerminalConfig(
            profile="trusted_full_access",
            trusted_full_access_acknowledged=True,
        ),
    )
    cfg.ensure_orchestrator_dirs()
    runner = TerminalRunner(cfg)
    with pytest.raises(PermissionError, match="TERMINAL_INTERNAL_STATE_GUARD"):
        runner.run_full_access_command(cmd, env={}, phase_id=1)


def test_mcp_executor_request_admin_allowed_and_observer_denied(tmp_path: Path) -> None:
    target = tmp_path / "index.html"
    target.write_text("<html></html>\n", encoding="utf-8")

    cfg = RuntimeConfig(workspace_dir=tmp_path)
    cfg.ensure_orchestrator_dirs()
    lock_mgr = FileLockManager(cfg)
    lock_mgr.commit_phase_locks(phase_id=18, explicit_files=["index.html"])
    req_mgr = ExecutorRequestManager(cfg)
    req, _ = req_mgr.submit_request(
        "index.html",
        reason="Touch look pad overlaps HUD button (bug)",
        severity="blocking",
        proposed_change="Adjust z-index to 39",
        phase_id=20,
        owner_phase_id=18,
    )

    rule = BUILTIN_MCP_RULE_PRESETS["workspace_full_access"]
    observer = make_builtin_principal("observer:gpt")
    admin = make_builtin_principal("admin")

    obs_svc = LapoMcpService(tmp_path, rule_profile=rule, principal=observer)
    listed_obs = obs_svc.list_executor_requests()
    assert listed_obs["ok"] is True
    assert listed_obs["pending_count"] == 1

    denied = obs_svc.decide_executor_request(request_id=req.request_id, decision="approve")
    assert denied["ok"] is False

    admin_svc = LapoMcpService(tmp_path, rule_profile=rule, principal=admin)
    decided = admin_svc.decide_executor_request(
        request_id=req.request_id,
        decision="approve",
        note="Approved via MCP admin",
    )
    assert decided["ok"] is True
    assert decided["status"] == "approved"
    assert not FileLockManager(cfg).is_locked("index.html")
