"""
Regression tests for LAPO v1.6.2 review-stall, Laya-cohort alignment,
digest-filtered board messages, transient scratch-file exclusion,
final verification pass before cycle-limit escalation, paused keep-alive,
MCP runtime/review observability, and local activity log timestamps.
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.phase_manager import PhaseManager
from lapo.mcp.identities import make_builtin_principal
from lapo.mcp.service import LapoMcpService
from lapo.review.gate import PhaseReviewGate
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom, resolve_review_room_dir
from lapo.review.runner import ObserverRunner, _is_transient_review_path


def test_review_room_persists_laya_cohort_and_filters_messages_by_evidence_digest(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()
    cfg = RuntimeConfig(
        workspace_dir=ws,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st),
    )
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan([{"name": "src/core/*", "prompt": "Core", "verification_commands": []}])

    policy_dict = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": [
                "observer:super",
                "observer:qwen",
                "observer:lightning",
                "observer:decision8b",
                "observer:gemma4b",
                "observer:inkling_small",
            ],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observers": {
                name: {
                    "enabled": True,
                    "can_read_source": True,
                    "can_submit_findings": True,
                    "can_discuss": True,
                    "allowed_paths": ["**"],
                }
                for name in ("super", "qwen", "lightning", "decision8b", "gemma4b", "inkling_small")
            },
        }
    }
    policy_path = cfg.orchestrator_dir / "review_policy.json"
    policy_path.write_text(json.dumps(policy_dict), encoding="utf-8")

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=ws.name, run_id="run_cohort")
    journal.append_event("phase.started", "Phase 1 started", phase_id=1, run_id="run_cohort")
    policy = ReviewPolicy.from_dict(policy_dict)
    room_dir = resolve_review_room_dir(cfg.orchestrator_dir)

    complex_cohort = ["observer:super", "observer:qwen", "observer:lightning"]

    # Cycle 1 (old digest) with a shared discussion message
    room_c1 = ReviewRoom(
        room_dir,
        journal=journal,
        policy=policy,
        project_id=ws.name,
        run_id="run_cohort",
        phase_id=1,
        evidence_digest="digest_old_1111",
        laya_tier="COMPLEX",
        selected_observers=complex_cohort,
        required_observers=complex_cohort,
    )
    for actor in complex_cohort:
        p = SimpleNamespace(actor_id=actor, role="observer", has_permission=lambda _perm: True)
        room_c1.submit_review(
            p,
            policy.observer_policy(actor),
            finding=None,
            no_findings=True,
            review_complete=True,
            idempotency_key=f"c1-{actor}",
        )
    qwen_p = SimpleNamespace(actor_id="observer:qwen", role="observer", has_permission=lambda _perm: True)
    room_c1.post_message(
        qwen_p,
        policy.observer_policy("observer:qwen"),
        message="Old cycle discussion message",
        finding_id=None,
        scope="shared",
        idempotency_key="msg-old-1",
    )

    # Cycle 2 (active digest) with the 3 COMPLEX observers completing & posting a new message
    room_c2 = ReviewRoom(
        room_dir,
        journal=journal,
        policy=policy,
        project_id=ws.name,
        run_id="run_cohort",
        phase_id=1,
        evidence_digest="digest_new_2222",
        laya_tier="COMPLEX",
        selected_observers=complex_cohort,
        required_observers=complex_cohort,
    )
    for actor in complex_cohort:
        p = SimpleNamespace(actor_id=actor, role="observer", has_permission=lambda _perm: True)
        room_c2.submit_review(
            p,
            policy.observer_policy(actor),
            finding=None,
            no_findings=True,
            review_complete=True,
            idempotency_key=f"c2-{actor}",
        )
    room_c2.post_message(
        qwen_p,
        policy.observer_policy("observer:qwen"),
        message="Current cycle discussion message",
        finding_id=None,
        scope="shared",
        idempotency_key="msg-new-2",
    )

    # Now open ReviewRoom via MCP service (which loads unmodified global 6-observer policy)
    svc = LapoMcpService(ws, state_dir=st, principal=make_builtin_principal("admin"))
    board = svc.get_review_board()
    assert board["ok"] is True
    assert board["laya_tier"] == "COMPLEX"
    assert board["evidence_digest"] == "digest_new_2222"
    assert board["review_stage"] == "cross_review"
    assert board["global_required_count"] == 6
    assert board["independent_review_progress"] == {
        "required_count": 3,
        "completed_count": 3,
        "pending_observers": [],
        "complete": True,
        "gate_open": True,
    }
    assert set(board["not_selected_for_phase"]) == {
        "observer:decision8b",
        "observer:gemma4b",
        "observer:inkling_small",
    }
    # Active messages strictly filtered to active evidence_digest; old digest preserved in historical_messages
    assert [m["message"] for m in board["messages"]] == ["Current cycle discussion message"]
    assert board["historical_message_count"] == 1
    assert [m["message"] for m in board["historical_messages"]] == ["Old cycle discussion message"]


def test_transient_scratch_files_ignored_by_observer_runner_and_journal_poll(tmp_path: Path) -> None:
    assert _is_transient_review_path("_tmp_phase3_check.mjs") is True
    assert _is_transient_review_path(".tmp-phase2-check.mjs") is True
    assert _is_transient_review_path("_tmp-verify.mjs") is True
    assert _is_transient_review_path("tmp-quick.js") is True
    assert _is_transient_review_path("scripts/.tmp_check.js") is True
    assert _is_transient_review_path("src/core/math.js.bak") is True
    assert _is_transient_review_path("src/core/math.js") is False

    orch = tmp_path / "orch"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-gpt",
                        "credential_key_id": "fake-key",
                    }
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="scratch-test")

    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=SimpleNamespace(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
    )
    scheduled: List[Any] = []
    runner.scheduler = SimpleNamespace(schedule=lambda pid, reason: scheduled.append((pid, reason)) or True)

    journal.record_file_revision(
        "_tmp_phase3_check.mjs",
        operation="write",
        new_content="console.log('temp');\n",
        phase_id=3,
        emit_event=True,
    )
    journal.record_file_revision(
        ".tmp-phase2-check.mjs",
        operation="write",
        new_content="console.log('temp2');\n",
        phase_id=3,
        emit_event=True,
    )
    runner._poll_journal_once()
    assert scheduled == []

    journal.record_file_revision(
        "src/core/math.js",
        operation="write",
        new_content="export const x = 1;\n",
        phase_id=3,
        emit_event=True,
    )
    runner._poll_journal_once()
    assert scheduled == [(3, "file.write.committed")]

    runner._load_settings()
    ev, _ = runner._collect_evidence(3)
    assert [item["path"] for item in ev] == ["src/core/math.js"]


def test_pass_plus_lead_reviewer_final_verification_approves_clean_fix_and_escalates_persistent_blocker(
    tmp_path: Path,
) -> None:
    orch = tmp_path / "orch_gate"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "max_review_cycles_per_phase": 2,
                "approval_timeout_s": 5,
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-final-verify")

    # Simulate 2 prior cycles completed (cycle 1 & cycle 2 requested changes), now Executor fixed cycle 2 -> cycle 3
    journal.record_file_revision("src/core/game-state.js", operation="write", new_content="v1\n", phase_id=3)
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=None)
    r1 = gate.register_lead_reviewer_approval_request(3, summary="c1")
    assert r1["cycle"] == 1 and r1["status"] == "pending_review" and r1["final_verification_only"] is False

    journal.record_file_revision("src/core/game-state.js", operation="patch", new_content="v2\n", phase_id=3)
    r2 = gate.register_lead_reviewer_approval_request(3, summary="c2")
    assert r2["cycle"] == 2 and r2["status"] == "pending_review" and r2["final_verification_only"] is False

    # Fix for cycle 2 arrives -> cycle 3 enters final_verification_only instead of blind immediate escalation
    journal.record_file_revision("src/core/game-state.js", operation="patch", new_content="v3_clean\n", phase_id=3)
    fake_runner = SimpleNamespace(
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: True),
        _last_result={
            "ok": True,
            "status": "reviewed",
            "phase_id": 3,
            "run_id": journal.run_id,
            "laya_tier": "COMPLEX",
            "selected_observers": ["lead"],
            "required_observers": ["observer:lead"],
            "evidence_digest": "dig_v3",
        },
        _current_evidence_digest=lambda _pid: "dig_v3",
    )
    gate.observer_runner = fake_runner
    res_clean = gate.wait_for_lead_reviewer_approval(
        3,
        summary="c3 clean fix",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.05,
    )
    assert res_clean["accepted"] is True
    assert res_clean["status"] == "lead_reviewer_approved"

    # Now verify that if cycle 3 STILL has blocking open live requests, it escalates to Owner (no 3rd change loop)
    orch2 = tmp_path / "orch_gate_esc"
    orch2.mkdir()
    (orch2 / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal2 = ActivityJournal(orch2 / "review_journal", project_id="gate-final-esc")
    gate2 = PhaseReviewGate(orch2, journal=journal2, review_bridge=None, observer_runner=None)
    for ver in ("v1\n", "v2\n"):
        journal2.record_file_revision("src/core/game-state.js", operation="write", new_content=ver, phase_id=3)
        gate2.register_lead_reviewer_approval_request(3, summary=ver)
    journal2.record_file_revision("src/core/game-state.js", operation="patch", new_content="v3_still_bad\n", phase_id=3)
    checks = {"calls": 0}

    def _still_blocking() -> bool:
        checks["calls"] += 1
        # Initial pre-check (Rule 1) is False; after runner inspects, a blocking live request appears
        return checks["calls"] >= 2

    res_esc = gate2.wait_for_lead_reviewer_approval(
        3,
        summary="c3 still bad",
        has_open_live_requests=_still_blocking,
        poll_interval_s=0.05,
    )
    assert res_esc["accepted"] is False
    assert res_esc["reason"] == "REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER"
    assert res_esc["approval_request"]["status"] == "escalated_to_owner"
    assert res_esc["approval_request"]["escalation_reason"] == "cycle_limit"


def test_orchestrator_paused_keep_alive_and_mcp_status_observability(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws_obs"
    ws.mkdir()
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan([{"name": "Phase 1", "prompt": "Build", "verification_commands": []}])

    orch = ProjectOrchestrator(cfg)
    pings: List[float] = []
    monkeypatch.setattr(orch.adapter, "discover_models", lambda: (pings.append(time.monotonic()) or [], None))
    monkeypatch.setattr(orch, "_paused_keep_alive_interval_s", lambda: 0.08)

    orch._running = True
    orch.pause("Auto-paused: Phase 1 escalated to Owner (REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER).")

    # MCP lapo_get_status must immediately surface paused execution state & reason
    svc = LapoMcpService(ws)
    st = svc.get_status()
    assert st["execution"]["state"] == "paused"
    assert st["execution"]["paused"] is True
    assert "REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER" in str(st["execution"]["pause_reason"])

    # While paused, _wait_if_paused must emit keep-alive pings so Strata never hits idle-error
    def _resume_soon() -> None:
        time.sleep(0.28)
        orch.resume()

    t = threading.Thread(target=_resume_soon, daemon=True)
    t.start()
    ok = orch._wait_if_paused()
    t.join(timeout=2.0)
    assert ok is True
    assert len(pings) >= 2

    st_resumed = svc.get_status()
    assert st_resumed["execution"]["state"] == "running"
    assert st_resumed["execution"]["paused"] is False
    assert st_resumed["execution"]["pause_reason"] is None


def test_activity_monitor_prefixes_local_timestamp_once() -> None:
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
        root.withdraw()
    except tk.TclError:
        pytest.skip("Tk display unavailable in this environment")

    from lapo.ui.activity_monitor import ActivityMonitor
    from lapo.ui.theme_manager import ThemeManager

    try:
        theme = ThemeManager(root)
        mon = ActivityMonitor(root, theme)
        mon.append_activity("[STATUS] Auto-paused: Phase 3 escalated", "warning")
        mon.append_activity("[12:34:56] Already stamped line", "info")
        content = mon.activity_pane.text.get("1.0", "end-1c").splitlines()
        assert len(content) == 2
        assert re.match(r"^\[\d{2}:\d{2}:\d{2}\] \[STATUS\] Auto-paused: Phase 3 escalated$", content[0])
        assert content[1] == "[12:34:56] Already stamped line"
    finally:
        root.destroy()


def test_review_room_filters_findings_by_active_digest_and_preserves_history(tmp_path: Path) -> None:
    orch = tmp_path / "orch_find_filter"
    orch.mkdir()
    journal = ActivityJournal(orch / "review_journal", project_id="find-filter", run_id="run_ff")
    rev1 = journal.record_file_revision(
        "index.html",
        operation="write",
        new_content="<html><body>v1</body></html>\n",
        phase_id=2,
        actor_id="executor:local",
        emit_event=True,
    )
    seq1 = journal.last_event_seq
    policy = ReviewPolicy.from_dict(
        {
            "multi_agent_review": {
                "enabled": True,
                "required_independent_observers": ["observer:qwen"],
                "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
                "observers": {
                    "qwen": {
                        "enabled": True,
                        "can_read_source": True,
                        "can_submit_findings": True,
                        "can_discuss": True,
                        "allowed_paths": ["**"],
                    }
                },
            }
        }
    )
    qwen = SimpleNamespace(actor_id="observer:qwen", role="observer", has_permission=lambda _p: True)
    room1 = ReviewRoom(
        resolve_review_room_dir(orch),
        journal=journal,
        policy=policy,
        project_id="find-filter",
        run_id="run_ff",
        phase_id=2,
        evidence_digest="digest_c1",
    )
    res1 = room1.submit_review(
        qwen,
        policy.observer_policy("observer:qwen"),
        finding={
            "title": "Old cycle finding",
            "description": "From cycle 1.",
            "event_seq": seq1,
            "category": "correctness",
            "severity": "medium",
            "confidence": 0.9,
            "evidence": [
                {
                    "file": "index.html",
                    "revision_id": rev1.file_revision_id,
                    "content_hash": rev1.content_hash,
                    "line_start": 1,
                    "line_end": 1,
                }
            ],
        },
        no_findings=False,
        review_complete=True,
        idempotency_key="ff-c1",
    )
    assert res1["ok"] is True
    old_fid = res1["record"]["finding_id"]

    # New digest cycle with a fresh finding
    room2 = ReviewRoom(
        resolve_review_room_dir(orch),
        journal=journal,
        policy=policy,
        project_id="find-filter",
        run_id="run_ff",
        phase_id=2,
        evidence_digest="digest_c2",
    )
    res2 = room2.submit_review(
        qwen,
        policy.observer_policy("observer:qwen"),
        finding={
            "title": "Current cycle finding",
            "description": "From cycle 2.",
            "event_seq": seq1,
            "category": "correctness",
            "severity": "medium",
            "confidence": 0.9,
            "evidence": [
                {
                    "file": "index.html",
                    "revision_id": rev1.file_revision_id,
                    "content_hash": rev1.content_hash,
                    "line_start": 1,
                    "line_end": 1,
                }
            ],
        },
        no_findings=False,
        review_complete=True,
        idempotency_key="ff-c2",
    )
    assert res2["ok"] is True
    new_fid = res2["record"]["finding_id"]

    board = room2.get_board(qwen)
    assert [f["finding_id"] for f in board["findings"]] == [new_fid]
    assert board["finding_count"] == 1
    assert board["historical_finding_count"] == 1
    assert [f["finding_id"] for f in board["historical_findings"]] == [old_fid]
    # Direct lookup by historical finding_id still resolves cleanly
    direct = room2.get_board(qwen, finding_id=old_fid)
    assert direct["ok"] is True and direct["findings"][0]["finding_id"] == old_fid


def test_obsolete_mid_phase_review_aborts_before_cross_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch = tmp_path / "orch_superseded"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-gpt",
                        "credential_key_id": "fake-key",
                    }
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="superseded-test")
    journal.record_file_revision("src/a.js", operation="write", new_content="export const a = 1;\n", phase_id=2, emit_event=True)

    stages_called: List[str] = []

    class _MutatingProvider:
        def complete_json(self, _sys: str, user_prompt: str) -> Dict[str, Any]:
            payload = json.loads(user_prompt)
            stages_called.append(payload["stage"])
            if payload["stage"] == "independent_review":
                # Simulate Executor committing a newer edit while mid-phase Independent Review was running
                journal.record_file_revision(
                    "src/a.js", operation="patch", new_content="export const a = 2;\n", phase_id=2, emit_event=True
                )
            return {"summary": "ok", "findings": []}

    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=SimpleNamespace(evaluate_and_enqueue=lambda **_kw: {"status": "ok", "enqueue_status": "none"}),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        phase_manager=SimpleNamespace(
            get_phase_by_id=lambda pid: SimpleNamespace(
                id=pid, name="P2", prompt="Work", phase_mode="implement", acceptance_criteria=[]
            )
        ),
        credential_store=object(),
    )
    monkeypatch.setattr(runner, "_provider", lambda _k, config=None: _MutatingProvider())
    res = runner._review_phase(2, reason="file.write.committed")
    assert res["ok"] is True
    assert res["status"] == "superseded_by_newer_evidence"
    assert stages_called == ["independent_review"]  # Cross-Review skipped on stale evidence


def test_gate_extends_timeout_while_runner_active_and_orchestrator_auto_resumes_after_timeout(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws_auto_resume"
    ws.mkdir()
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan([{"name": "Phase 1", "prompt": "Build", "verification_commands": []}])

    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "max_review_cycles_per_phase": 2,
                "approval_timeout_s": 0.25,
            },
        }
    }
    (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")

    orch = ProjectOrchestrator(cfg)
    orch.activity_journal.record_file_revision(
        "index.html", operation="write", new_content="<html></html>\n", phase_id=1, emit_event=True
    )

    # 1. Gate extends past initial 0.25s timeout while ObserverRunner reports active review, then approves cleanly
    state = {"active": True}
    fake_runner = SimpleNamespace(
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: True),
        _last_result={},
        _current_evidence_digest=lambda _pid: "dig_live",
        is_phase_review_active=lambda pid: bool(state["active"] and int(pid) == 1),
    )

    def _finish_after_initial_timeout() -> None:
        time.sleep(0.40)  # longer than 0.25s initial timeout
        fake_runner._last_result = {
            "ok": True,
            "status": "reviewed",
            "phase_id": 1,
            "run_id": orch.activity_journal.run_id,
            "laya_tier": "COMPLEX",
            "selected_observers": ["lead"],
            "required_observers": ["observer:lead"],
            "evidence_digest": "dig_live",
        }
        state["active"] = False

    orch.review_gate.observer_runner = fake_runner
    t = threading.Thread(target=_finish_after_initial_timeout, daemon=True)
    t.start()
    gate_res = orch.review_gate.wait_for_lead_reviewer_approval(
        1,
        summary="P1",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.05,
    )
    t.join(timeout=2.0)
    assert gate_res["accepted"] is True
    assert gate_res["status"] == "lead_reviewer_approved"

    # 2. If Executor was auto-paused by a review timeout, `_on_observer_review_finished` auto-resumes it
    orch.review_gate.approval_requests_path.write_text(
        json.dumps(
            {
                "1": {
                    "phase_id": 1,
                    "status": "escalated_to_owner",
                    "escalation_reason": "timeout",
                    "cycle": 1,
                    "max_review_cycles": 2,
                }
            }
        ),
        encoding="utf-8",
    )
    orch._running = True
    orch.pause(
        "Auto-paused: Phase 1 escalated to Owner (REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER).",
        reason_code="REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER",
        phase_id=1,
    )
    assert orch.is_paused is True
    orch._on_observer_review_finished(
        {
            "ok": True,
            "status": "reviewed",
            "phase_id": 1,
            "arbitration_status": "queued",
        }
    )
    assert orch.is_paused is False
    assert orch.review_gate.list_approval_requests() == []


def test_mcp_status_does_not_leak_previous_phase_or_digest_review_fields(tmp_path: Path) -> None:
    ws = tmp_path / "ws_no_leak"
    st = tmp_path / "st_no_leak"
    ws.mkdir()
    st.mkdir()
    cfg = RuntimeConfig(
        workspace_dir=ws,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st),
    )
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan(
        [
            {"name": "P1", "prompt": "One", "verification_commands": []},
            {"name": "P2", "prompt": "Two", "verification_commands": []},
        ]
    )
    pm.plan.phases[0].status = "completed"
    pm.plan.completed_phase_ids = [1]
    pm.plan.active_phase_id = 2
    pm.plan.phases[1].status = "active"
    pm.save()

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=ws.name, run_id="run_p2")
    journal.append_event("phase.started", "P2 started", phase_id=2, run_id="run_p2")

    # Runner last_result is still from Phase 1 with a waived observer
    (cfg.orchestrator_dir / "observer_runner_state.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "cross_review": {},
                "last_result": {
                    "ok": True,
                    "status": "reviewed",
                    "phase_id": 1,
                    "run_id": "run_p2",
                    "laya_tier": "COMPLEX",
                    "selected_observers": ["qwen", "super"],
                    "quorum_waived_observers": ["lightning"],
                    "evidence_digest": "dig_phase1",
                    "arbitration_status": "none",
                    "observers": {
                        "gemini": {
                            "status": "failed",
                            "accepted": 0,
                            "returned": 0,
                            "error": "http_401: provider authentication failed",
                        }
                    },
                },
                "runner_health": {
                    "status": "missing_required_providers",
                    "policy_enabled": True,
                    "configured_observers": ["observer:gpt"],
                    "required_observers": ["observer:gpt", "observer:gemini"],
                    "missing_required_observers": ["observer:gemini"],
                    "last_error": "missing observer:gemini",
                    "updated_utc": "2026-12-22T10:00:00+00:00",
                },
            }
        ),
        encoding="utf-8",
    )

    svc = LapoMcpService(ws, state_dir=st)
    status = svc.get_status()
    rev = status["review"]
    # Phase 2 has no active_cycle yet -> must NOT inherit Phase 1's laya_tier, evidence_digest, or waived_observers
    assert rev["laya_tier"] is None
    assert rev["evidence_digest"] is None
    assert rev["selected_observers"] == []
    assert rev["waived_observers"] == []
    assert rev["last_runner_phase_id"] == 1
    assert rev["last_runner_evidence_digest"] == "dig_phase1"
    assert rev["observer_runner"]["status"] == "missing_required_providers"
    assert rev["observer_runner"]["configured_observers"] == ["observer:gpt"]
    assert rev["observer_runner"]["missing_required_observers"] == ["observer:gemini"]
    assert rev["last_runner_observers"]["gemini"]["status"] == "failed"
    assert rev["last_runner_observers"]["gemini"]["error"].startswith("http_401")


def test_main_window_syncs_pause_resume_buttons_on_auto_pause() -> None:
    from lapo.ui.main_window import LapoMainWindow

    class _FakeBtn:
        def __init__(self, state: str) -> None:
            self._state = state

        def cget(self, key: str) -> str:
            assert key == "state"
            return self._state

        def configure(self, **kw: Any) -> None:
            if "state" in kw:
                self._state = kw["state"]

    fake_win = SimpleNamespace(
        _closing=False,
        _orchestrator=SimpleNamespace(is_running=True, is_paused=True),
        btn_pause=_FakeBtn("normal"),
        btn_resume_run=_FakeBtn("disabled"),
    )
    LapoMainWindow._sync_pause_resume_buttons(fake_win)
    assert fake_win.btn_pause.cget("state") == "disabled"
    assert fake_win.btn_resume_run.cget("state") == "normal"

    fake_win._orchestrator.is_paused = False
    LapoMainWindow._sync_pause_resume_buttons(fake_win)
    assert fake_win.btn_pause.cget("state") == "normal"
    assert fake_win.btn_resume_run.cget("state") == "disabled"

 
 
def test_observer_runner_persists_missing_required_provider_health(tmp_path: Path) -> None:
    orch = tmp_path / "orch_health"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-gpt",
                        "credential_key_id": "fake-gpt-key",
                    }
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=ActivityJournal(orch / "review_journal", project_id="runner-health"),
        review_bridge=SimpleNamespace(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
    )

    assert runner.start() is False
    state = json.loads((orch / "observer_runner_state.json").read_text(encoding="utf-8"))
    health = state["runner_health"]
    assert health["status"] == "missing_required_providers"
    assert health["missing_required_observers"] == ["observer:gemini"]
    assert "observer:gemini" in str(health["last_error"])
    status = runner.get_status()
    assert status["status"] == "missing_required_providers"
    assert status["runner_health"]["status"] == "missing_required_providers"


def test_review_gate_fails_fast_when_internal_runner_cannot_start(tmp_path: Path) -> None:
    orch = tmp_path / "orch_gate_start_failure"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "approval_timeout_s": 60,
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-start-failure", run_id="run_gate_failure")
    journal.record_file_revision(
        "src/index.js", operation="write", new_content="export const ok = true;\\n", phase_id=1
    )

    fake_runner = SimpleNamespace(
        scheduler=None,
        start=lambda: False,
        get_status=lambda: {
            "ok": False,
            "status": "missing_required_providers",
            "last_error": "observer:lead is not configured",
            "configured_observers": [],
            "missing_required_observers": ["observer:lead"],
        },
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=fake_runner)
    started = time.monotonic()
    result = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase complete",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.01,
    )
    elapsed = time.monotonic() - started

    assert result["accepted"] is False
    assert result["reason"] == "OBSERVER_RUNNER_NOT_READY"
    assert result["observer_runner"]["status"] == "missing_required_providers"
    assert elapsed < 1.0
    request = gate.list_approval_requests()[0]
    assert request["observer_runner_health"]["status"] == "missing_required_providers"
    assert request["observer_failure_reason"] == "OBSERVER_RUNNER_NOT_READY"


def test_review_gate_does_not_auto_approve_laya_skipped_review(tmp_path: Path) -> None:
    orch = tmp_path / "orch_gate_laya_skip"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "approval_timeout_s": 60,
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-laya-skip", run_id="run_gate_laya")
    journal.record_file_revision(
        "src/index.js", operation="write", new_content="export const ok = true;\\n", phase_id=1
    )
    fake_runner = SimpleNamespace(
        _last_result={
            "ok": True,
            "status": "skipped_by_laya_tier",
            "phase_id": 1,
            "run_id": journal.run_id,
            "laya_tier": "COMPLEX",
            "selected_observers": [],
            "trigger": "phase_approval_request",
        },
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: True),
        get_status=lambda: {"ok": True, "status": "running", "configured_observers": ["observer:lead"]},
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=fake_runner)
    result = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase complete",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.01,
    )

    assert result["accepted"] is False
    assert result["reason"] == "OBSERVER_REVIEW_SKIPPED_BY_LAYA_TIER"
    assert not gate.decisions_path.exists()


def test_mcp_revision_without_phase_plan_returns_review_warning(tmp_path: Path) -> None:
    ws = tmp_path / "ws_without_plan"
    ws.mkdir()
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    service = LapoMcpService(ws, principal=make_builtin_principal("admin"))

    result = service._record_mcp_file_revision(
        cfg,
        "src/demo.py",
        operation="mcp_write",
        new_content="print('ok')\\n",
        previous_content=None,
    )

    assert result["journal_written"] is True
    assert result["phase_id"] is None
    assert "will not auto-schedule" in result["review_warning"]

 
 
def test_review_gate_fails_fast_for_current_lead_provider_failure(tmp_path: Path) -> None:
    orch = tmp_path / "orch_provider_failure"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "approval_timeout_s": 60,
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-provider-failure", run_id="run_provider_failure")
    journal.record_file_revision(
        "src/index.js", operation="write", new_content="export const ok = true;\\n", phase_id=1
    )
    failed_result = {
        "ok": True,
        "status": "independent_review_pending",
        "phase_id": 1,
        "run_id": journal.run_id,
        "evidence_digest": "digest-current",
        "trigger": "phase_approval_request",
        "selected_observers": ["lead"],
        "observers": {
            "lead": {"status": "failed", "error": "http_401: provider authentication failed"}
        },
    }
    fake_runner = SimpleNamespace(
        _last_result=failed_result,
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: True),
        get_status=lambda: {"ok": True, "status": "running", "configured_observers": ["observer:lead"]},
        _current_evidence_digest=lambda _phase: "digest-current",
        is_phase_review_active=lambda _phase: False,
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=fake_runner)
    started = time.monotonic()
    result = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase complete",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.01,
    )

    assert result["accepted"] is False
    assert result["reason"] == "LEAD_REVIEWER_PROVIDER_FAILED"
    assert result["runner"]["evidence_digest"] == "digest-current"
    assert time.monotonic() - started < 1.0


def test_scheduled_runner_exception_is_persisted_as_review_error(tmp_path: Path) -> None:
    orch = tmp_path / "orch_scheduled_exception"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:gpt",
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-model",
                        "credential_key_id": "fake-key",
                    }
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="scheduled-exception", run_id="run_scheduled_exception")
    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=SimpleNamespace(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
    )

    def fail_run(*_args: Any, **_kwargs: Any) -> Dict[str, Any]:
        raise RuntimeError("simulated runner failure")

    runner.run_phase = fail_run  # type: ignore[method-assign]
    runner._run_scheduled(1, "phase_approval_request")

    state = json.loads((orch / "observer_runner_state.json").read_text(encoding="utf-8"))
    assert state["last_result"]["status"] == "error"
    assert state["last_result"]["phase_id"] == 1
    assert state["runner_health"]["status"] == "error"
    assert "simulated runner failure" in state["runner_health"]["last_error"]
    assert runner.get_status()["runner_health"]["status"] == "error"



def test_review_gate_fails_fast_when_runner_rejects_review_schedule(tmp_path: Path) -> None:
    orch = tmp_path / "orch_scheduler_reject"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "approval_timeout_s": 60,
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-scheduler-reject", run_id="run_scheduler_reject")
    journal.record_file_revision(
        "src/index.js", operation="write", new_content="export const ok = true;\\n", phase_id=1
    )
    fake_runner = SimpleNamespace(
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: False),
        get_status=lambda: {
            "ok": True,
            "status": "running",
            "configured_observers": ["observer:lead"],
            "missing_required_observers": [],
        },
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=fake_runner)
    started = time.monotonic()
    result = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase complete",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.01,
    )

    assert result["accepted"] is False
    assert result["reason"] == "OBSERVER_REVIEW_NOT_SCHEDULED"
    assert result["observer_runner"]["status"] == "scheduling_failed"
    assert time.monotonic() - started < 1.0
    request = gate.list_approval_requests()[0]
    assert request["observer_runner_health"]["status"] == "scheduling_failed"
    assert request["observer_failure_reason"] == "OBSERVER_REVIEW_NOT_SCHEDULED"


def test_review_gate_does_not_accept_lead_selected_but_not_required(tmp_path: Path) -> None:
    orch = tmp_path / "orch_lead_not_required"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "approval_timeout_s": 60,
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-lead-not-required", run_id="run_lead_not_required")
    journal.record_file_revision(
        "src/index.js", operation="write", new_content="export const ok = true;\\n", phase_id=1
    )
    fake_runner = SimpleNamespace(
        _last_result={
            "ok": True,
            "status": "reviewed",
            "phase_id": 1,
            "run_id": journal.run_id,
            "trigger": "phase_approval_request",
            "selected_observers": ["lead"],
            "required_observers": [],
            "evidence_digest": "digest-current",
            "observers": {"lead": {"status": "completed", "accepted": 0, "returned": 0}},
        },
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: True),
        get_status=lambda: {"ok": True, "status": "running", "configured_observers": ["observer:lead"]},
        _current_evidence_digest=lambda _phase: "digest-current",
        is_phase_review_active=lambda _phase: False,
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=fake_runner)
    result = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase complete",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.01,
    )

    assert result["accepted"] is False
    assert result["reason"] == "LEAD_REVIEWER_NOT_REQUIRED"
    assert gate.list_approval_requests()[0]["observer_failure_reason"] == "LEAD_REVIEWER_NOT_REQUIRED"


def test_runner_no_evidence_includes_run_id_and_gate_fails_fast(tmp_path: Path) -> None:
    orch = tmp_path / "orch_no_evidence"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "approval_timeout_s": 60,
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "lead": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-lead",
                        "credential_key_id": "fake-lead-key",
                    }
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="gate-no-evidence", run_id="run_no_evidence")
    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=SimpleNamespace(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
    )
    no_ev = runner._review_phase(1, reason="phase_approval_request")
    assert no_ev["status"] == "no_evidence"
    assert no_ev["run_id"] == "run_no_evidence"

    fake_runner = SimpleNamespace(
        _last_result=no_ev,
        start=lambda: True,
        scheduler=SimpleNamespace(schedule=lambda *_a, **_kw: True),
        get_status=lambda: {"ok": True, "status": "running", "configured_observers": ["observer:lead"]},
        is_phase_review_active=lambda _phase: False,
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=None, observer_runner=fake_runner)
    started = time.monotonic()
    result = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase complete",
        has_open_live_requests=lambda: False,
        poll_interval_s=0.01,
    )

    assert result["accepted"] is False
    assert result["reason"] == "OBSERVER_REVIEW_NO_EVIDENCE"
    assert time.monotonic() - started < 1.0
    assert gate.list_approval_requests()[0]["observer_failure_reason"] == "OBSERVER_REVIEW_NO_EVIDENCE"

