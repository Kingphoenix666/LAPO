"""Phase 5 tests: CLI (`lapo review ...`), atomic policy persistence, and GUI `ReviewPanel`."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from lapo.cli import main as cli_main
from lapo.config import RuntimeConfig
from lapo.core.live_request_manager import LiveRequestManager
from lapo.review.arbiter import (
    AUTHORITY_MODE_MANUAL_APPROVAL,
    AUTHORITY_MODE_SINGLE_OWNER,
    ArbiterPolicy,
    save_live_request_policy,
)
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom


@dataclass
class _DummyPrincipal:
    actor_id: str
    role: str = "observer"

    def has_permission(self, _perm: str) -> bool:
        return True


def _setup_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Tuple[Path, RuntimeConfig, ActivityJournal, ReviewRoom]:
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()

    policy_dict = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {
                "enabled": True,
                "independent_first": False,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observers": {
                "gpt": {
                    "enabled": True,
                    "can_read_source": True,
                    "can_submit_findings": True,
                    "can_discuss": True,
                    "can_suggest_live_requests": True,
                    "allowed_paths": ["**"],
                },
                "gemini": {
                    "enabled": True,
                    "can_read_source": True,
                    "can_submit_findings": True,
                    "can_discuss": True,
                    "can_suggest_live_requests": True,
                    "allowed_paths": ["**"],
                },
            },
            "live_request_policy": {
                "authority_mode": "user_only",
                "delivery_policy": "safe_tool_boundary",
            },
        }
    }
    policy_path = cfg.orchestrator_dir / "review_policy.json"
    policy_path.write_text(json.dumps(policy_dict, indent=2), encoding="utf-8")

    journal = ActivityJournal(
        cfg.orchestrator_dir / "review_journal",
        project_id=ws.name,
        run_id="run_phase5_test",
    )
    review_policy = ReviewPolicy.from_dict(policy_dict)
    room = ReviewRoom(
        cfg.orchestrator_dir / "review_room",
        journal=journal,
        policy=review_policy,
        project_id=ws.name,
        run_id="run_phase5_test",
        phase_id=1,
    )
    return ws, cfg, journal, room


def _seed_finding(
    journal: ActivityJournal,
    room: ReviewRoom,
    *,
    actor_id: str,
    rel_path: str,
    content: str,
    title: str,
    recommended_change: str,
    idempotency_key: str,
) -> Dict[str, Any]:
    rev = journal.record_file_revision(
        rel_path,
        operation="write",
        new_content=content,
        phase_id=1,
        actor_id="executor:local",
        source="phase5_test",
        emit_event=True,
    )
    principal = _DummyPrincipal(actor_id=actor_id)
    profile = room.policy.observer_policy(actor_id)
    assert profile is not None
    return room.submit_review(
        principal,
        profile,
        finding={
            "event_seq": journal.last_event_seq,
            "category": "correctness",
            "severity": "high",
            "confidence": 0.92,
            "title": title,
            "description": f"Issue detected in {rel_path}.",
            "recommended_change": recommended_change,
            "suggest_live_request": True,
            "evidence": [
                {
                    "file": rel_path,
                    "revision_id": rev.file_revision_id,
                    "content_hash": rev.content_hash,
                    "line_start": 1,
                    "line_end": 1,
                }
            ],
        },
        no_findings=False,
        review_complete=False,
        idempotency_key=idempotency_key,
    )


def test_save_and_reload_live_request_policy_preserves_other_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ws, cfg, _journal, _room = _setup_workspace(tmp_path, monkeypatch)
    policy_path = cfg.orchestrator_dir / "review_policy.json"

    updated = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_SINGLE_OWNER,
        primary_owner="observer:gpt",
        fallback_owner="observer:gemini",
        delivery_policy="after_current_turn",
        cooldown_seconds=12.0,
        max_requests_per_phase=5,
    )
    save_live_request_policy(policy_path, updated)

    raw = json.loads(policy_path.read_text(encoding="utf-8"))
    # Unrelated sections must remain intact.
    assert raw["multi_agent_review"]["enabled"] is True
    assert "gpt" in raw["multi_agent_review"]["observers"]
    assert raw["multi_agent_review"]["review_room"]["allow_observer_discussion"] is True

    reloaded = ArbiterPolicy.load(policy_path)
    assert reloaded.authority_mode == AUTHORITY_MODE_SINGLE_OWNER
    assert reloaded.primary_owner == "observer:gpt"
    assert reloaded.fallback_owner == "observer:gemini"
    assert reloaded.delivery_policy == "after_current_turn"
    assert reloaded.cooldown_seconds == pytest.approx(12.0)
    assert reloaded.max_requests_per_phase == 5


def test_cli_review_authority_status_pause_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws, _cfg, _journal, _room = _setup_workspace(tmp_path, monkeypatch)

    # Initial status should be fail-closed user_only
    rc = cli_main(["review", "status", "--workspace", str(ws), "--json"])
    assert rc == 0
    board = json.loads(capsys.readouterr().out)
    assert board["policy"]["authority_mode"] == "user_only"
    assert board["paused"] is False

    # Update authority policy via CLI
    rc = cli_main(
        [
            "review",
            "authority",
            "--workspace",
            str(ws),
            "--mode",
            "manual_approval",
            "--primary",
            "observer:gpt",
            "--fallback",
            "observer:gemini",
            "--delivery",
            "after_current_turn",
            "--cooldown",
            "15",
            "--max-per-phase",
            "4",
            "--json",
        ]
    )
    assert rc == 0
    auth_out = json.loads(capsys.readouterr().out)
    assert auth_out["ok"] is True
    assert auth_out["policy"]["authority_mode"] == AUTHORITY_MODE_MANUAL_APPROVAL
    assert auth_out["policy"]["primary_owner"] == "observer:gpt"
    assert auth_out["policy"]["delivery_policy"] == "after_current_turn"

    # Pause and resume via CLI
    assert cli_main(["review", "pause", "--workspace", str(ws), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["paused"] is True

    assert cli_main(["review", "status", "--workspace", str(ws), "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["paused"] is True
    assert st["policy"]["authority_mode"] == AUTHORITY_MODE_MANUAL_APPROVAL

    assert cli_main(["review", "resume", "--workspace", str(ws), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["paused"] is False


def test_cli_review_evaluate_proposals_approve_and_reject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws, cfg, journal, room = _setup_workspace(tmp_path, monkeypatch)

    # Seed two independent findings on two different files
    _seed_finding(
        journal,
        room,
        actor_id="observer:gpt",
        rel_path="src/alpha.py",
        content="def alpha():\n    return 1\n",
        title="Alpha returns constant instead of computed value",
        recommended_change="Return computed result from alpha().",
        idempotency_key="p5_alpha",
    )
    _seed_finding(
        journal,
        room,
        actor_id="observer:gemini",
        rel_path="src/beta.py",
        content="def beta():\n    return None\n",
        title="Beta missing error check",
        recommended_change="Validate input before processing in beta().",
        idempotency_key="p5_beta",
    )

    # Switch to manual_approval so proposals queue for explicit operator action
    assert (
        cli_main(
            [
                "review",
                "authority",
                "--workspace",
                str(ws),
                "--mode",
                "manual_approval",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Evaluate phase 1
    assert cli_main(["review", "evaluate", "--workspace", str(ws), "--phase", "1", "--json"]) == 0
    eval_out = json.loads(capsys.readouterr().out)
    assert eval_out["arbitration"]["merged_group_count"] == 2

    # Inspect pending proposals
    assert cli_main(["review", "proposals", "--workspace", str(ws), "--json"]) == 0
    props_out = json.loads(capsys.readouterr().out)
    pending = props_out["pending_proposals"]
    assert len(pending) == 2

    first_id = pending[0]["decision_id"]
    second_id = pending[1]["decision_id"]

    # Approve first proposal -> should enqueue via internal arbiter channel, never touching user_request.json
    assert cli_main(["review", "approve", "--workspace", str(ws), "--proposal", first_id, "--json"]) == 0
    app_out = json.loads(capsys.readouterr().out)
    assert app_out["ok"] is True
    assert app_out["enqueued_request"]["origin_type"] == "multi_agent_review"
    assert not (cfg.orchestrator_dir / "user_request.json").exists()

    lrm = LiveRequestManager(cfg)
    assert lrm.has_in_flight_observer_request() is True

    # Reject second proposal
    assert (
        cli_main(
            [
                "review",
                "reject",
                "--workspace",
                str(ws),
                "--proposal",
                second_id,
                "--reason",
                "not_needed_now",
                "--json",
            ]
        )
        == 0
    )
    rej_out = json.loads(capsys.readouterr().out)
    assert rej_out["ok"] is True

    # No pending proposals should remain
    assert cli_main(["review", "proposals", "--workspace", str(ws), "--json"]) == 0
    after = json.loads(capsys.readouterr().out)
    assert after["pending_proposals"] == []
    assert after["needs_user_decision"] == []


def test_review_panel_ui_refresh_apply_pause_approve_and_reject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
        root.withdraw()
    except tk.TclError:
        pytest.skip("Tk display not available in this environment")

    from lapo.ui import review_panel as rp_mod

    ws, cfg, journal, room = _setup_workspace(tmp_path, monkeypatch)
    finding_result = _seed_finding(
        journal,
        room,
        actor_id="observer:gpt",
        rel_path="src/ui_target.py",
        content="x = 1\n",
        title="Target variable shadowed",
        recommended_change="Rename inner variable to avoid shadowing.",
        idempotency_key="p5_ui_1",
    )
    gemini_message = room.post_message(
        _DummyPrincipal(actor_id="observer:gemini"),
        room.policy.observer_policy("observer:gemini"),
        message="I reviewed the finding independently and agree with the evidence.",
        finding_id=finding_result["record"]["finding_id"],
        scope="cross_review",
        idempotency_key="p5_ui_shared_message",
    )
    assert gemini_message["ok"]

    logs = []
    panel = rp_mod.ReviewPanel(
        root,
        get_workspace_dir=lambda: ws,
        get_active_bridge=lambda: None,
        get_active_phase_id=lambda: 1,
        get_active_executor_loop=lambda: True,
        get_orchestrator_dir=lambda: cfg.orchestrator_dir,
        on_log=lambda msg, lvl: logs.append((lvl, msg)),
        theme_manager=None,
    )

    try:
        panel.refresh_from_disk()
        assert "Cross-Review OPEN" in panel.var_review_room_summary.get()
        assert "Findings: 1" in panel.var_review_room_summary.get()
        assert "Discussion messages: 1" in panel.var_review_room_summary.get()
        room_text = panel.review_room_text.get("1.0", "end")
        assert "observer:gemini" in room_text
        assert "I reviewed the finding independently" in room_text
        assert panel.tree.get_children() == ()  # No proposal has been evaluated yet.
        assert panel.var_authority_mode.get() == "user_only"

        # Apply manual_approval policy via GUI control
        panel.var_authority_mode.set("manual_approval")
        panel.var_primary_owner.set("observer:gpt")
        panel.var_delivery_policy.set("safe_tool_boundary")
        panel.apply_policy()

        reloaded = ArbiterPolicy.load(cfg.orchestrator_dir / "review_policy.json")
        assert reloaded.authority_mode == AUTHORITY_MODE_MANUAL_APPROVAL
        assert reloaded.primary_owner == "observer:gpt"

        # Pause & resume toggle
        panel.toggle_pause()
        assert panel._paused is True
        panel.toggle_pause()
        assert panel._paused is False

        # Evaluate and verify row appears in Treeview
        panel.evaluate_now()
        rows = panel.tree.get_children()
        assert len(rows) == 1

        # Select row and approve
        panel.tree.selection_set(rows[0])
        panel._on_select_proposal()
        detail = panel.detail_text.get("1.0", "end").strip()
        assert "Proposal:" in detail

        monkeypatch.setattr(rp_mod.messagebox, "showwarning", lambda *a, **kw: None)
        panel.approve_selected()
        assert len(panel.tree.get_children()) == 0
        assert LiveRequestManager(cfg).has_in_flight_observer_request() is True
        assert any("Approved proposal" in m for _, m in logs)
    finally:
        root.destroy()


def test_approve_selected_is_blocked_without_executor_but_reject_remains_usable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    from lapo.ui import review_panel as rp_mod

    class _FakeTree:
        def selection(self):
            return ("row-1",)

        def item(self, _item, _option):
            # ttk.Treeview.item(..., "values") returns the values tuple itself.
            return ("proposal-after-completion",)

    calls = {"approve": 0, "reject": 0, "info": []}

    class _FakeBridge:
        def approve_proposal_and_enqueue(self, *_args, **_kwargs):
            calls["approve"] += 1
            return {"ok": True}

        def reject_proposal(self, proposal_id, **kwargs):
            calls["reject"] += 1
            assert proposal_id == "proposal-after-completion"
            assert kwargs["approver_id"] == "user"
            return True

    bridge = _FakeBridge()
    panel = SimpleNamespace(
        _get_active_executor_loop=lambda: False,
        tree=_FakeTree(),
        _resolve_bridge=lambda: bridge,
        refresh_from_disk=lambda: None,
        _log=lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        rp_mod.messagebox,
        "showinfo",
        lambda title, message, **_kwargs: calls["info"].append((title, message)),
    )
    monkeypatch.setattr(
        rp_mod.simpledialog,
        "askstring",
        lambda *_args, **_kwargs: "rejected_after_completion",
    )

    rp_mod.ReviewPanel.approve_selected(panel)
    assert calls["approve"] == 0
    assert calls["info"] and calls["info"][0][0] == "Executor Not Running"

    # Reject is an operator-side state resolution and remains usable after completion.
    rp_mod.ReviewPanel.reject_selected(panel)
    assert calls["reject"] == 1


def test_evaluate_now_blocks_automatic_arbiter_delivery_without_executor(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from lapo.ui import review_panel as rp_mod

    calls = {"evaluate": 0, "info": [], "refresh": 0}
    policy = SimpleNamespace(authority_mode="coordinator_only")

    class _Bridge:
        arbiter = SimpleNamespace(policy=policy)

        def evaluate_and_enqueue(self, **_kwargs):
            calls["evaluate"] += 1
            return {"arbitration": {"merged_group_count": 1}, "enqueue_status": "queued"}

    bridge = _Bridge()
    panel = SimpleNamespace(
        _resolve_bridge=lambda: bridge,
        _get_active_executor_loop=lambda: False,
        _resolve_active_phase=lambda _bridge: 7,
        refresh_from_disk=lambda **_kwargs: calls.__setitem__("refresh", calls["refresh"] + 1),
        _log=lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        rp_mod.messagebox, "showinfo",
        lambda title, message, **_kwargs: calls["info"].append((title, message)),
    )

    rp_mod.ReviewPanel.evaluate_now(panel)
    assert calls["evaluate"] == 0
    assert calls["info"] and calls["info"][0][0] == "Executor Not Running"

    # User-only authority can still evaluate and prepare a manual proposal after completion.
    policy.authority_mode = "user_only"
    rp_mod.ReviewPanel.evaluate_now(panel)
    assert calls["evaluate"] == 1
    assert calls["refresh"] == 1


def test_reject_selected_surfaces_journal_failure_and_refreshes(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from lapo.ui import review_panel as rp_mod

    class _FakeTree:
        def selection(self):
            return ("row-1",)

        def item(self, _item, _option):
            return ("proposal-journal-failure",)

    class _FailingBridge:
        def reject_proposal(self, *_args, **_kwargs):
            raise RuntimeError("ActivityJournal event could not be written")

    calls = {"refresh": 0, "errors": []}
    panel = SimpleNamespace(
        tree=_FakeTree(),
        _resolve_bridge=lambda: _FailingBridge(),
        refresh_from_disk=lambda: calls.__setitem__("refresh", calls["refresh"] + 1),
    )
    monkeypatch.setattr(rp_mod.simpledialog, "askstring", lambda *_args, **_kwargs: "test rejection")
    monkeypatch.setattr(
        rp_mod.messagebox, "showerror",
        lambda title, message, **_kwargs: calls["errors"].append((title, message)),
    )

    rp_mod.ReviewPanel.reject_selected(panel)
    assert calls["refresh"] == 1
    assert calls["errors"] and calls["errors"][0][0] == "Rejection Audit Warning"


def test_final_review_bridge_releases_worker_on_close_or_gui_teardown(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    import tkinter as tk
    from lapo.ui import session_controller as session_mod

    class _FakeDialog:
        def __init__(self, _root, _theme, _report, _markdown):
            self.result = (False, True)
            self.exists = True

        def winfo_exists(self):
            return self.exists

        def destroy(self):
            self.exists = False

        def lift(self):
            return None

    class _FakeRoot:
        def __init__(self):
            self.exists = True
            self.wait_calls = 0

        def winfo_exists(self):
            return self.exists

        def after(self, _delay, callback):
            callback()
            return "after-id"

        def wait_window(self, dialog):
            self.wait_calls += 1
            dialog.destroy()

    monkeypatch.setattr(session_mod, "FinalReviewDialog", _FakeDialog)
    root = _FakeRoot()
    win = SimpleNamespace(_closing=False, root=root, theme=None, _final_review_dialog=None)
    result = session_mod.bridge_final_review(win, {"model_name": "test"}, "# report")
    assert result == (False, True)
    assert root.wait_calls == 1
    assert win._final_review_dialog is None

    # A second request while a report is already open is rejected, not nested/reused.
    existing = _FakeDialog(root, None, {"model_name": "old"}, "old report")
    win._final_review_dialog = existing
    root.wait_calls = 0
    result = session_mod.bridge_final_review(win, {"model_name": "new"}, "# new report")
    assert result == (False, False)
    assert root.wait_calls == 0
    assert win._final_review_dialog is existing

    # If Tk has begun teardown before scheduling, the waiting worker is still released.
    def fail_after(_delay, _callback):
        raise tk.TclError("application has been destroyed")

    root.after = fail_after
    win._final_review_dialog = None
    result = session_mod.bridge_final_review(win, {"model_name": "test"}, "# report")
    assert result == (False, False)


def test_dismiss_final_review_dialog_destroys_non_modal_window() -> None:
    from types import SimpleNamespace
    from lapo.ui.main_window import LapoMainWindow

    class _Dialog:
        def __init__(self):
            self.destroyed = False

        def winfo_exists(self):
            return True

        def destroy(self):
            self.destroyed = True

    import threading

    dialog = _Dialog()
    pending_done = threading.Event()
    fake_window = SimpleNamespace(
        _final_review_dialog=dialog,
        _final_review_done_event=pending_done,
    )
    LapoMainWindow._dismiss_final_review_dialog(fake_window)
    assert dialog.destroyed is True
    assert fake_window._final_review_dialog is None
    assert pending_done.is_set()
    assert fake_window._final_review_done_event is None

    # A worker may still be waiting for an after() callback when no dialog exists yet.
    pending_before_open = threading.Event()
    fake_window._final_review_done_event = pending_before_open
    LapoMainWindow._dismiss_final_review_dialog(fake_window)
    assert pending_before_open.is_set()


def test_orchestrator_public_executor_state_is_fail_closed() -> None:
    import threading
    from lapo.core.orchestrator import ProjectOrchestrator

    orchestrator = ProjectOrchestrator.__new__(ProjectOrchestrator)
    orchestrator._running = True
    orchestrator._project_finished = False
    orchestrator._stop_event = threading.Event()
    assert orchestrator.has_active_executor_loop is True

    orchestrator._project_finished = True
    assert orchestrator.has_active_executor_loop is False
    orchestrator._project_finished = False
    orchestrator._stop_event.set()
    assert orchestrator.has_active_executor_loop is False
    orchestrator._stop_event.clear()
    orchestrator._running = False
    assert orchestrator.has_active_executor_loop is False


def test_main_window_executor_callback_fails_closed_when_worker_or_app_stops() -> None:
    from types import SimpleNamespace
    from lapo.ui.main_window import LapoMainWindow

    orchestrator = SimpleNamespace(is_running=True, has_active_executor_loop=True)
    worker = SimpleNamespace(is_alive=lambda: True)
    window = SimpleNamespace(
        _closing=False,
        _orchestrator=orchestrator,
        _worker_thread=worker,
    )
    assert LapoMainWindow._has_active_executor_loop(window) is True

    window._closing = True
    assert LapoMainWindow._has_active_executor_loop(window) is False
    window._closing = False

    worker.is_alive = lambda: False
    assert LapoMainWindow._has_active_executor_loop(window) is False
    worker.is_alive = lambda: True

    orchestrator.is_running = False
    assert LapoMainWindow._has_active_executor_loop(window) is False
    orchestrator.is_running = True

    orchestrator.has_active_executor_loop = False
    assert LapoMainWindow._has_active_executor_loop(window) is False


def test_review_panel_auto_refresh_stops_while_hidden_or_paused() -> None:
    from types import SimpleNamespace
    from lapo.ui import review_panel as rp_mod

    calls = {"after": 0, "refresh": 0}
    panel = SimpleNamespace(
        _destroyed=False,
        _paused=False,
        _poll_after_id=None,
        _refresh_in_progress=False,
        _get_is_closing=lambda: False,
        winfo_exists=lambda: True,
        winfo_ismapped=lambda: False,
        after=lambda _delay, _callback: calls.__setitem__("after", calls["after"] + 1) or "poll-id",
        _poll_auto_refresh=lambda: None,
        _schedule_auto_refresh=lambda: rp_mod.ReviewPanel._schedule_auto_refresh(panel),
        refresh_from_disk=lambda **_kwargs: calls.__setitem__("refresh", calls["refresh"] + 1),
        _log=lambda *_args, **_kwargs: None,
    )

    rp_mod.ReviewPanel._schedule_auto_refresh(panel)
    assert calls["after"] == 0  # Hidden panels do not keep a timer alive.

    panel.winfo_ismapped = lambda: True
    rp_mod.ReviewPanel._schedule_auto_refresh(panel)
    assert calls["after"] == 1

    # Once hidden again, the pending callback does not refresh or reschedule itself.
    panel.winfo_ismapped = lambda: False
    rp_mod.ReviewPanel._poll_auto_refresh(panel)
    assert calls["refresh"] == 0
    assert calls["after"] == 1
    assert panel._poll_after_id is None

    panel._paused = True
    panel.winfo_ismapped = lambda: True
    rp_mod.ReviewPanel._schedule_auto_refresh(panel)
    assert calls["after"] == 1


def test_review_room_banner_uses_explicit_count_units_and_scope() -> None:
    from types import SimpleNamespace
    from lapo.ui import review_panel as rp_mod

    captured = {"summary": "", "text": ""}
    panel = SimpleNamespace(
        var_review_room_summary=SimpleNamespace(set=lambda value: captured.__setitem__("summary", value)),
        _set_review_room_text=lambda value: captured.__setitem__("text", value),
    )
    board = {
        "ok": True,
        "review_stage": "cross_review",
        "required_independent_observers": ["gpt", "gemini"],
        "completed_independent_observers": ["gpt", "gemini"],
        "pending_independent_observers": [],
        "finding_count": 2,
        "messages": [],
        "run_id": "run-1",
        "phase_id": 3,
        "room_id": "room-1",
        "suggestions": [
            {"finding_id": "f1", "executor_delivery": False},
            {"finding_id": "f1", "executor_delivery": True},
            {"finding_id": "f2", "executor_delivery": False},
        ],
    }
    rp_mod.ReviewPanel.update_review_room_from_board(
        panel,
        board,
        arbiter_board={"promoted_finding_ids": ["f1", "f2"], "promoted_request_count": 99},
    )
    assert "Phase-3 Suggestions: 3" in captured["summary"]
    assert "2 distinct finding(s) historically promoted via Arbiter" in captured["summary"]
    assert "1 suggestion record(s) auto-delivered" in captured["summary"]


def test_phase5_isolation_no_laya_strata_or_mcp_imports() -> None:
    import ast

    root = Path(__file__).resolve().parent.parent
    forbidden_prefixes = ("lapo.supervision", "lapo.adapters.strata", "mcp")
    for rel in ("lapo/cli_review.py", "lapo/ui/review_panel.py"):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        for mod in imported:
            for bad in forbidden_prefixes:
                assert mod != bad and not mod.startswith(bad + "."), (
                    f"Forbidden import '{mod}' found in {rel}"
                )


def test_review_panel_active_bridge_syncs_cross_process_run_id_with_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lapo.mcp.identities import make_builtin_principal
    from lapo.mcp.policies import resolve_rule_profile
    from lapo.mcp.service import LapoMcpService
    from lapo.review.bridge import ReviewLiveRequestBridge
    from lapo.ui.review_panel import ReviewPanel

    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()

    policy_doc = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observers": {
                "gpt": {"allowed_paths": ["**"]},
                "gemini": {"allowed_paths": ["**"]},
            },
        }
    }
    (cfg.orchestrator_dir / "review_policy.json").write_text(
        json.dumps(policy_doc, indent=2), encoding="utf-8"
    )

    # Simulate an active GUI bridge created BEFORE another process (MCP) writes the live run.
    stale_gui_journal = ActivityJournal(
        cfg.orchestrator_dir / "review_journal",
        project_id=ws.name,
        run_id="run_stale_gui",
    )
    assert stale_gui_journal.last_event_seq == 0
    active_bridge = ReviewLiveRequestBridge.from_orchestrator_dir(
        cfg.orchestrator_dir,
        live_request_manager=LiveRequestManager(cfg),
        journal=stale_gui_journal,
    )

    # Another process writes events and opens cross-review under a new run_id.
    mcp_journal = ActivityJournal(
        cfg.orchestrator_dir / "review_journal",
        project_id=ws.name,
        run_id="run_mcp_live",
    )
    rev = mcp_journal.record_file_revision(
        "src/sync_target.py",
        operation="write",
        new_content="def f(x):\n    return x\n",
        phase_id=None,
        actor_id="external_mcp_client",
        source="mcp_write",
        emit_event=True,
    )

    gpt_svc = LapoMcpService(
        ws,
        workspace_alias="sync_demo",
        state_dir=cfg.orchestrator_dir,
        rule_profile=resolve_rule_profile("workspace_full_access"),
        principal=make_builtin_principal("observer:gpt"),
    )
    gemini_svc = LapoMcpService(
        ws,
        workspace_alias="sync_demo",
        state_dir=cfg.orchestrator_dir,
        rule_profile=resolve_rule_profile("workspace_full_access"),
        principal=make_builtin_principal("observer:gemini"),
    )
    assert gpt_svc.submit_review_finding(
        finding={
            "event_seq": mcp_journal.last_event_seq,
            "category": "correctness",
            "severity": "medium",
            "confidence": 0.9,
            "title": "Cross-process sync check",
            "description": "Ensure GUI active bridge tracks MCP run_id.",
            "evidence": [
                {
                    "file": rev.path,
                    "revision_id": rev.file_revision_id,
                    "content_hash": rev.content_hash,
                    "line_start": 1,
                    "line_end": 2,
                }
            ],
        },
        review_complete=True,
        idempotency_key="sync-gpt-finding",
    )["ok"]
    assert gemini_svc.submit_review_finding(
        finding=None,
        no_findings=True,
        review_complete=True,
        idempotency_key="sync-gemini-done",
    )["ok"]
    assert gemini_svc.post_review_message(
        message="Cross-review message from MCP.",
        scope="cross_review",
        idempotency_key="sync-gemini-msg",
    )["ok"]

    # GUI reads the board via the pre-existing active_bridge and must match MCP's exact room.
    panel = ReviewPanel.__new__(ReviewPanel)
    panel._get_workspace_dir = lambda: ws
    panel._get_active_phase_id = lambda: None

    gui_board = panel._read_review_room_board(active_bridge)
    mcp_board = gpt_svc.get_review_board()
    assert gui_board["ok"] is True
    assert gui_board["run_id"] == "run_mcp_live" == mcp_board["run_id"]
    assert gui_board["room_id"] == mcp_board["room_id"]
    assert gui_board["review_stage"] == "cross_review"
    assert gui_board["finding_count"] == 1
    assert len(gui_board["messages"]) == 1


def test_def02_cli_review_reject_json_on_journal_failure_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from lapo.review.bridge import ReviewLiveRequestBridge

    ws, cfg, journal, room = _setup_workspace(tmp_path, monkeypatch)
    _seed_finding(
        journal,
        room,
        actor_id="observer:gpt",
        rel_path="src/cli_reject_def02.py",
        content="def f():\n    return 1\n",
        title="CLI reject journal failure test",
        recommended_change="Handle failure cleanly.",
        idempotency_key="def02_cli_seed",
    )
    assert cli_main([
        "review", "authority", "--workspace", str(ws), "--mode", "manual_approval", "--json"
    ]) == 0
    capsys.readouterr()
    assert cli_main(["review", "evaluate", "--workspace", str(ws), "--phase", "1", "--json"]) == 0
    capsys.readouterr()
    assert cli_main(["review", "proposals", "--workspace", str(ws), "--json"]) == 0
    props = json.loads(capsys.readouterr().out)["pending_proposals"]
    assert len(props) == 1
    proposal_id = props[0]["decision_id"]

    orig_append = ActivityJournal.append_event

    def fail_on_reject(self, event_type, *args, **kwargs):
        if event_type == "arbiter.proposal.rejected":
            raise OSError("disk full")
        return orig_append(self, event_type, *args, **kwargs)

    monkeypatch.setattr(ActivityJournal, "append_event", fail_on_reject)
    rc = cli_main([
        "review", "reject", "--workspace", str(ws), "--proposal", proposal_id,
        "--reason", "disk_full_case", "--json",
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["proposal_id"] == proposal_id
    assert out["arbiter_rejected"] is True
    assert out["journal_written"] is False
    assert out["recovery_queued"] is True
    assert "ActivityJournal" in out["error"]

    # Restore writable journal and verify durable cross-instance outbox recovery (exactly once).
    monkeypatch.setattr(ActivityJournal, "append_event", orig_append)
    reloaded_journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=ws.name)
    reloaded_bridge = ReviewLiveRequestBridge.from_orchestrator_dir(
        cfg.orchestrator_dir,
        live_request_manager=LiveRequestManager(cfg),
        journal=reloaded_journal,
    )
    flush_res = reloaded_bridge.flush_pending_journal_events()
    assert flush_res["ok"] is True
    assert len(flush_res["replayed"]) == 1
    assert flush_res["remaining"] == 0

    events = reloaded_journal.read_events(after_seq=0, event_types=["arbiter.proposal.rejected"])["events"]
    assert len(events) == 1
    assert events[0]["metadata"]["proposal_id"] == proposal_id


def test_def05_gui_worker_teardown_running_state_guard_and_final_review_dismiss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    import tkinter as tk
    from types import SimpleNamespace
    from lapo.events import EventBus
    from lapo.ui import session_controller as sc_mod
    from lapo.ui.main_window import LapoMainWindow

    # 1) Worker finally must exit cleanly if root.after() raises tk.TclError during teardown.
    unhandled: list[Any] = []
    orig_hook = threading.excepthook
    monkeypatch.setattr(threading, "excepthook", lambda args: unhandled.append(args.exc_value))

    class _FakeOrch:
        def __init__(self, **_kwargs):
            pass

        def run(self, **_kwargs):
            return {"ok": True}

    def _boom_after(_delay, _cb):
        raise tk.TclError("application has been destroyed")

    monkeypatch.setattr(sc_mod, "ProjectOrchestrator", _FakeOrch)
    cfg = RuntimeConfig(workspace_dir=tmp_path)
    cfg.ensure_orchestrator_dirs()
    win_worker = SimpleNamespace(
        _closing=False,
        _event_bus=EventBus(),
        _orchestrator=None,
        _worker_thread=None,
        root=SimpleNamespace(after=_boom_after),
        _persist_user_settings=lambda: None,
        _set_running_ui_state=lambda _flag: None,
        _set_status_text=lambda _text: None,
        _bridge_manual_approval=lambda *_a: (True, ""),
        _bridge_final_review=lambda *_a: (False, False),
        _bridge_terminal_approval=lambda *_a: (True, ""),
    )
    sc_mod.launch_orchestrator_thread(win_worker, cfg, phases=[], resume=False)
    win_worker._worker_thread.join(timeout=3.0)
    monkeypatch.setattr(threading, "excepthook", orig_hook)
    assert not win_worker._worker_thread.is_alive()
    assert unhandled == []

    # 2) _set_running_ui_state(False) must be a no-op when _closing=True or root is gone.
    def _must_not_touch(*_args, **_kwargs):
        raise AssertionError("Widget/panel touched during shutdown!")

    guard_widget = SimpleNamespace(configure=_must_not_touch)
    guard_win = SimpleNamespace(
        _closing=True,
        root=SimpleNamespace(winfo_exists=lambda: True),
        btn_start=guard_widget,
        review_panel=SimpleNamespace(refresh_from_disk=_must_not_touch),
        phase_editor=SimpleNamespace(highlight_active_phase=_must_not_touch),
        lock_panel=SimpleNamespace(refresh_from_disk=_must_not_touch),
    )
    LapoMainWindow._set_running_ui_state(guard_win, False)

    guard_win._closing = False
    guard_win.root = SimpleNamespace(winfo_exists=lambda: False)
    LapoMainWindow._set_running_ui_state(guard_win, False)

    # 3) _wait_for_worker_and_destroy must dismiss a late FinalReviewDialog & release waiter before root.destroy().
    order: list[str] = []

    class _LateDialog:
        def winfo_exists(self):
            return True

        def destroy(self):
            order.append("dialog_destroyed")

    class _CloseRoot:
        def winfo_exists(self):
            return True

        def destroy(self):
            order.append("root_destroyed")

    done_evt = threading.Event()
    close_win = SimpleNamespace(
        _worker_thread=SimpleNamespace(is_alive=lambda: False),
        _final_review_dialog=_LateDialog(),
        _final_review_done_event=done_evt,
        root=_CloseRoot(),
    )
    close_win._dismiss_final_review_dialog = lambda: LapoMainWindow._dismiss_final_review_dialog(close_win)
    LapoMainWindow._wait_for_worker_and_destroy(close_win, remaining_ms=0)
    assert done_evt.is_set()
    assert close_win._final_review_dialog is None
    assert order == ["dialog_destroyed", "root_destroyed"]


def test_risk04_update_from_board_syncs_auto_refresh_on_external_pause_resume() -> None:
    from types import SimpleNamespace
    from lapo.ui import review_panel as rp_mod

    events: list[str] = []

    class _Var:
        def set(self, _v):
            pass

    class _Btn:
        def configure(self, **_kw):
            pass

    class _Tree:
        def get_children(self):
            return ()

        def delete(self, _r):
            pass

        def insert(self, *_a, **_kw):
            pass

    panel = SimpleNamespace(
        var_authority_mode=_Var(),
        var_delivery_policy=_Var(),
        var_primary_owner=_Var(),
        var_fallback_owner=_Var(),
        var_summary=_Var(),
        btn_toggle_pause=_Btn(),
        btn_approve=_Btn(),
        btn_reject=_Btn(),
        tree=_Tree(),
        _proposals_by_id={},
        _paused=False,
        _set_detail_text=lambda _t: None,
        _get_active_executor_loop=lambda: False,
        _cancel_auto_refresh=lambda: events.append("cancel"),
        _schedule_auto_refresh=lambda: events.append("schedule"),
    )

    rp_mod.ReviewPanel.update_from_board(panel, {"paused": True, "policy": {}})
    assert panel._paused is True
    assert events == ["cancel"]

    rp_mod.ReviewPanel.update_from_board(panel, {"paused": False, "policy": {}})
    assert panel._paused is False
    assert events == ["cancel", "schedule"]



