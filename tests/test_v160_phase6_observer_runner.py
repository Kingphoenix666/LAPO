from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from lapo.review.gate import PhaseReviewGate
from lapo.review.journal import ActivityJournal
from lapo.review.providers.base import (
    ObserverProviderConfig,
    ObserverProviderError,
    extract_json_object,
)
from lapo.review.providers.openai_provider import OpenAIObserverProvider
from lapo.review.providers.gemini_provider import GeminiObserverProvider
from lapo.review.scheduler import ReviewScheduler


class _FakeCredentials:
    def __init__(self, expected_key_id: str = "test-openai"):
        self.calls = 0
        self.expected_key_id = expected_key_id

    def get_secret(self, category: str, key_id: str) -> str:
        self.calls += 1
        assert category == "provider_api_keys"
        assert key_id == self.expected_key_id
        return "unit-test-secret"


class _FakeResponse:
    def __init__(self, status_code: int, payload=None, text: str = "", headers=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text
        self.headers = headers or {}

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_observer_provider_config_has_provider_specific_defaults():
    gpt = ObserverProviderConfig.from_dict("gpt", {})
    gemini = ObserverProviderConfig.from_dict("gemini", {})
    assert gpt.provider_type == "openai"
    assert gemini.provider_type == "gemini"
    assert not gpt.enabled
    assert not gemini.enabled


def test_observer_provider_config_rejects_credential_bearing_endpoint():
    with pytest.raises(ValueError):
        ObserverProviderConfig.from_dict(
            "gpt",
            {
                "provider_type": "openai",
                "base_url": "https://user:password@example.invalid/v1?api_key=secret",
            },
        )


def test_observer_provider_rejects_secret_pasted_as_vault_id():
    with pytest.raises(ValueError):
        ObserverProviderConfig.from_dict(
            "gpt",
            {"credential_key_id": "sk-proj-abcdefghijklmnop"},
        )
    with pytest.raises(ValueError):
        ObserverProviderConfig.from_dict(
            "gemini",
            {"credential_key_id": "AIza123456789012345678901234"},
        )


def test_observer_provider_requires_https_for_remote_endpoint():
    with pytest.raises(ValueError):
        ObserverProviderConfig.from_dict(
            "gpt",
            {
                "provider_type": "openai",
                "base_url": "http://api.openai.com/v1",
            },
        )
    local = ObserverProviderConfig.from_dict(
        "gpt",
        {
            "provider_type": "openai",
            "base_url": "http://127.0.0.1:8080/v1",
        },
    )
    assert local.base_url == "http://127.0.0.1:8080/v1"


def test_extract_json_object_accepts_plain_and_fenced_json():
    assert extract_json_object('{"findings": []}') == {"findings": []}
    assert extract_json_object('```json\n{"findings": []}\n```') == {"findings": []}


def test_openai_adapter_uses_vault_key_and_parses_json(monkeypatch):
    cfg = ObserverProviderConfig.from_dict(
        "gpt",
        {
            "enabled": True,
            "provider_type": "openai",
            "model": "test-model",
            "credential_key_id": "test-openai",
            "base_url": "https://api.openai.com/v1",
        },
    )
    captured = {}

    def fake_post(self, url, *, json, headers, timeout, proxies, allow_redirects):
        captured["allow_redirects"] = allow_redirects
        captured["url"] = url
        captured["headers"] = dict(headers)
        captured["payload"] = dict(json)
        return _FakeResponse(
            200,
            {"choices": [{"message": {"content": '{"summary":"ok","findings":[]}'}}]},
        )

    monkeypatch.setattr("requests.Session.post", fake_post)
    credentials = _FakeCredentials()
    adapter = OpenAIObserverProvider(cfg, credentials)
    result = adapter.complete_json("system", "user")
    assert result == {"summary": "ok", "findings": []}
    assert credentials.calls == 1
    assert captured["url"] == "https://api.openai.com/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer unit-test-secret"
    assert captured["allow_redirects"] is False
    assert captured["payload"]["model"] == "test-model"
    assert captured["payload"]["max_completion_tokens"] == cfg.max_output_tokens


def test_gemini_adapter_uses_header_key_and_json_mode(monkeypatch):
    cfg = ObserverProviderConfig.from_dict(
        "gemini",
        {
            "enabled": True,
            "provider_type": "gemini",
            "model": "gemini-test",
            "credential_key_id": "test-gemini",
            "base_url": "https://generativelanguage.googleapis.com/v1beta",
        },
    )
    captured = {}

    def fake_post(self, url, *, json, headers, timeout, proxies, allow_redirects):
        captured["allow_redirects"] = allow_redirects
        captured["url"] = url
        captured["headers"] = dict(headers)
        captured["payload"] = dict(json)
        return _FakeResponse(
            200,
            {"candidates": [{
                "finishReason": "STOP",
                "content": {"parts": [{"text": '{"summary":"ok","findings":[]}'}]},
            }]},
        )

    monkeypatch.setattr("requests.Session.post", fake_post)
    adapter = GeminiObserverProvider(cfg, _FakeCredentials("test-gemini"))
    result = adapter.complete_json("system", "user")
    assert result == {"summary": "ok", "findings": []}
    assert captured["url"] == "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent"
    assert "?" not in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "unit-test-secret"
    assert captured["allow_redirects"] is False
    assert captured["payload"]["generationConfig"]["responseMimeType"] == "application/json"


def test_provider_http_error_redacts_secret_from_exception(monkeypatch):
    cfg = ObserverProviderConfig.from_dict(
        "gpt",
        {
            "enabled": True,
            "provider_type": "openai",
            "model": "test-model",
            "credential_key_id": "test-openai",
            "base_url": "https://api.openai.com/v1",
            "max_retries": 0,
        },
    )

    def fake_post(self, url, *, json, headers, timeout, proxies, allow_redirects):
        assert allow_redirects is False
        return _FakeResponse(401, text="invalid key unit-test-secret")

    monkeypatch.setattr("requests.Session.post", fake_post)
    adapter = OpenAIObserverProvider(cfg, _FakeCredentials())
    with pytest.raises(ObserverProviderError) as err:
        adapter.complete_json("system", "user")
    assert "unit-test-secret" not in str(err.value)
    assert err.value.category == "auth_rejected"


def test_review_scheduler_ignores_stream_deltas_and_schedules_committed_changes():
    calls = []
    scheduler = ReviewScheduler(
        lambda phase, reason: calls.append((phase, reason)),
        debounce_seconds=0,
        min_interval_seconds=30,
    )
    scheduler.on_event(SimpleNamespace(type=SimpleNamespace(value="content_delta"), data={"phase_id": 2}))
    assert scheduler._pending == {}
    scheduler.on_event(SimpleNamespace(type=SimpleNamespace(value="verification_result"), data={"phase_id": 2}))
    assert 2 in scheduler._pending
    assert "verification_result" in scheduler._pending[2][1]

    last_dispatch = __import__("time").monotonic()
    scheduler._last_dispatched[3] = last_dispatch
    assert scheduler.schedule(3, "file_committed")
    assert scheduler._pending[3][0] >= last_dispatch + 29.9
    assert scheduler.schedule(3, "phase_completion_proposed", immediate=True)
    assert scheduler._pending[3][0] < last_dispatch + 5.0

    scheduler.cancel(2)
    scheduler.cancel(3)
    assert scheduler._pending == {}


def test_event_bus_supports_observer_unsubscription():
    from lapo.events import EventBus, EventType

    bus = EventBus()
    seen = []

    def callback(event):
        seen.append(event)

    bus.subscribe(callback)
    bus.unsubscribe(callback)
    bus.emit(EventType.LOG, "should not reach removed subscriber")
    assert seen == []


def test_runner_journal_cursor_detects_external_mcp_file_commits(tmp_path):
    from lapo.review.runner import ObserverRunner

    journal = ActivityJournal(tmp_path / "review_journal", project_id="phase6-journal-watcher")
    runner = ObserverRunner(
        orchestrator_dir=tmp_path,
        journal=journal,
        review_bridge=object(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
    )
    scheduled = []
    runner.scheduler = SimpleNamespace(
        schedule=lambda phase_id, reason: scheduled.append((phase_id, reason)) or True
    )

    journal.record_file_revision(
        "src/from_mcp.py",
        operation="write",
        new_content="value = 1\n",
        phase_id=4,
        actor_id="executor:external",
        source="mcp_write_file",
        emit_event=True,
    )
    assert runner._poll_journal_once() is False
    assert scheduled == [(4, "file.write.committed")]


def test_manual_review_gate_approval_is_invalidated_by_new_revision(tmp_path):
    journal = ActivityJournal(tmp_path / "review_journal", project_id="phase6-test")
    journal.record_file_revision(
        "src/module.py",
        operation="write",
        new_content="value = 1\n",
        phase_id=3,
        emit_event=False,
    )
    gate = PhaseReviewGate(
        tmp_path,
        journal=journal,
        review_bridge=None,
        observer_runner=None,
    )
    approval = gate.approve_manual(3, actor_id="user", note="reviewed")
    assert approval["ok"]
    first = gate.evaluate(3)
    assert first["accepted"] is True
    assert first["mode"] == "off"
    assert first["status"] == "disabled"  # Manual approval must not implicitly enable the gate.

    policy_path = tmp_path / "review_policy.json"
    policy_path.write_text(
        json.dumps({"multi_agent_review": {"review_gate": {"mode": "manual"}}}),
        encoding="utf-8",
    )
    assert gate.evaluate(3)["accepted"] is True

    journal.record_file_revision(
        "src/module.py",
        operation="patch",
        new_content="value = 2\n",
        phase_id=3,
        emit_event=False,
    )
    stale = gate.evaluate(3)
    assert stale["accepted"] is False
    assert stale["decision"]["decision"] == "stale"


def test_review_gate_default_is_off(tmp_path):
    journal = ActivityJournal(tmp_path / "review_journal", project_id="phase6-default")
    gate = PhaseReviewGate(tmp_path, journal=journal, review_bridge=None)
    result = gate.evaluate(1)
    assert result["accepted"] is True
    assert result["mode"] == "off"


def test_required_review_gate_rejects_incomplete_cross_review(tmp_path):
    journal = ActivityJournal(tmp_path / "review_journal", project_id="phase6-required")
    (tmp_path / "review_policy.json").write_text(
        json.dumps({"multi_agent_review": {"review_gate": {"mode": "required_owner_review"}}}),
        encoding="utf-8",
    )

    class _IncompleteRunner:
        def run_phase(self, phase_id, *, reason, wait_lock):
            return {
                "ok": True,
                "status": "cross_review_partial",
                "phase_id": phase_id,
            }

    gate = PhaseReviewGate(
        tmp_path,
        journal=journal,
        review_bridge=None,
        observer_runner=_IncompleteRunner(),
    )
    result = gate.evaluate(1)
    assert result["accepted"] is False
    assert result["reason"] == "OBSERVER_REVIEW_NOT_COMPLETED"


def test_internal_runner_completes_independent_then_cross_review_without_cloud_calls(tmp_path, monkeypatch):
    from lapo.review.runner import ObserverRunner
    from lapo.mcp.identities import make_builtin_principal

    orchestrator_dir = tmp_path / "state"
    orchestrator_dir.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-gpt",
                        "credential_key_id": "fake-gpt-key",
                    },
                    "gemini": {
                        "enabled": True,
                        "provider_type": "gemini",
                        "model": "fake-gemini",
                        "credential_key_id": "fake-gemini-key",
                    },
                },
                "scheduler": {"debounce_seconds": 0},
            },
            "live_request_policy": {"authority_mode": "user_only"},
        }
    }
    (orchestrator_dir / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")

    journal = ActivityJournal(orchestrator_dir / "review_journal", project_id="phase6-runner-test")
    journal.record_file_revision(
        "src/example.py",
        operation="write",
        new_content="def calculate(value):\n    return value + 1\n# sk-abcdefghijklmnop\n",
        phase_id=1,
        emit_event=True,
    )
    journal.record_file_revision(
        "src/deleted.py",
        operation="write",
        new_content="old content = True\n",
        phase_id=1,
        emit_event=True,
    )
    journal.record_file_revision(
        "src/deleted.py",
        operation="delete",
        new_content=None,
        previous_content="old content = True\n",
        phase_id=1,
        deleted=True,
        emit_event=True,
    )

    class _FakeBridge:
        def evaluate_and_enqueue(self, **kwargs):
            return {"ok": True, "enqueue_status": "none"}

    provider_calls = {"gpt_independent": 0, "gemini_independent": 0, "gpt_cross_review": 0, "gemini_cross_review": 0}

    class _FakeProvider:
        def __init__(self, observer_id):
            self.observer_id = observer_id

        def complete_json(self, system_prompt, user_prompt):
            payload = json.loads(user_prompt)
            assert payload["evidence"]
            stage_key = "independent" if payload["stage"] == "independent_review" else "cross_review"
            call_key = f"{self.observer_id}_{stage_key}"
            provider_calls[call_key] += 1
            if payload["stage"] == "independent_review":
                evidence = payload["evidence"][0]
                findings = [{
                    "title": "Input validation is missing",
                    "description": "The function accepts values without validating the expected input type.",
                    "event_seq": evidence["event_seq"],
                    "category": "correctness",
                    "severity": "medium",
                    "confidence": 0.9,
                    "evidence": [{
                        "revision_id": evidence["revision_id"],
                        "content_hash": evidence["content_hash"],
                        "line_start": 1,
                        "line_end": 2,
                    }],
                }]
            else:
                findings = []
                # Simulate one transient Gemini cross-review failure. The completed
                # GPT pass must be persisted and not charged/re-run on retry.
                if self.observer_id == "gemini" and provider_calls[call_key] == 1:
                    raise RuntimeError("simulated transient Gemini failure")
            return {"summary": "Independent check complete.", "findings": findings}

    phase_manager = SimpleNamespace(
        get_phase_by_id=lambda phase_id: SimpleNamespace(
            id=phase_id,
            name="Phase 1",
            prompt="Implement a small function.",
            phase_mode="implement",
            acceptance_criteria=[],
        )
    )
    runner = ObserverRunner(
        orchestrator_dir=orchestrator_dir,
        journal=journal,
        review_bridge=_FakeBridge(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        phase_manager=phase_manager,
        event_bus=None,
        credential_store=object(),
    )
    monkeypatch.setattr(runner, "_provider", lambda observer_id: _FakeProvider(observer_id))

    runner._load_settings()
    evidence, _ = runner._collect_evidence(1)
    assert evidence
    assert [item["path"] for item in evidence] == ["src/example.py"]
    assert "sk-abcdefghijklmnop" not in evidence[0]["content"]

    first_result = runner._review_phase(1, reason="unit_test_first_attempt")
    assert first_result["ok"] is True
    assert first_result["status"] == "cross_review_partial"
    assert first_result["evidence_count"] == 1
    assert provider_calls["gpt_cross_review"] == 1
    assert provider_calls["gemini_cross_review"] == 1

    # Simulate an application restart: the second Runner must load the
    # persisted GPT cross-review completion and retry only Gemini.
    restarted_runner = ObserverRunner(
        orchestrator_dir=orchestrator_dir,
        journal=journal,
        review_bridge=_FakeBridge(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        phase_manager=phase_manager,
        event_bus=None,
        credential_store=object(),
    )
    monkeypatch.setattr(restarted_runner, "_provider", lambda observer_id: _FakeProvider(observer_id))
    state_key = restarted_runner._cross_review_key(1, first_result["evidence_digest"])
    assert restarted_runner._completed_cross_reviewers(state_key) == {"gpt"}

    retry_result = restarted_runner._review_phase(1, reason="unit_test_retry_after_restart")
    assert retry_result["ok"] is True
    assert retry_result["status"] == "reviewed"
    assert provider_calls["gpt_cross_review"] == 1
    assert provider_calls["gemini_cross_review"] == 2

    from lapo.review.policy import ReviewPolicy
    from lapo.review.room import ReviewRoom

    room = ReviewRoom(
        orchestrator_dir / "review_room",
        journal=journal,
        policy=ReviewPolicy.load(orchestrator_dir / "review_policy.json"),
        project_id=journal.project_id,
        run_id=journal.run_id,
        phase_id=1,
    )
    board = room.get_board(make_builtin_principal("observer:gpt"))
    assert board["review_stage"] == "cross_review"
    assert set(board["completed_independent_observers"]) == {"observer:gpt", "observer:gemini"}
    assert len(board["findings"]) == 2
    assert len(board["messages"]) == 2


def test_review_room_evidence_digest_separates_cycles_and_unifies_path(tmp_path):
    from lapo.review.policy import ReviewPolicy
    from lapo.review.room import ReviewRoom, resolve_review_room_dir
    from lapo.mcp.identities import make_builtin_principal

    orch = tmp_path / "orch"
    orch.mkdir()
    assert resolve_review_room_dir(orch) == (orch / "review_room").resolve()

    policy = ReviewPolicy.from_dict({
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {"enabled": True, "independent_first": True},
        }
    })
    journal = ActivityJournal(orch / "review_journal", project_id="cycle-test")
    gpt = make_builtin_principal("observer:gpt")
    gemini = make_builtin_principal("observer:gemini")

    # Cycle 1: digest_a
    room1 = ReviewRoom(
        resolve_review_room_dir(orch),
        journal=journal,
        policy=policy,
        project_id=journal.project_id,
        run_id=journal.run_id,
        phase_id=1,
        evidence_digest="digest_a",
    )
    room1.submit_review(gpt, policy.observer_policy("observer:gpt"), finding=None, no_findings=True, review_complete=True, idempotency_key="c1_gpt")
    room1.submit_review(gemini, policy.observer_policy("observer:gemini"), finding=None, no_findings=True, review_complete=True, idempotency_key="c1_gem")
    board1 = room1.get_board(gpt)
    assert board1["evidence_digest"] == "digest_a"
    assert board1["review_stage"] == "cross_review"

    # Cycle 2 (same phase, new evidence digest): must reset to independent_review
    room2 = ReviewRoom(
        resolve_review_room_dir(orch),
        journal=journal,
        policy=policy,
        project_id=journal.project_id,
        run_id=journal.run_id,
        phase_id=1,
        evidence_digest="digest_b",
    )
    board2 = room2.get_board(gpt)
    assert board2["evidence_digest"] == "digest_b"
    assert board2["review_stage"] == "independent_review"
    assert board2["completed_independent_observers"] == []

    # Re-opening without explicit digest inherits persisted active cycle (digest_b)
    room3 = ReviewRoom(
        resolve_review_room_dir(orch),
        journal=journal,
        policy=policy,
        project_id=journal.project_id,
        run_id=journal.run_id,
        phase_id=1,
    )
    assert room3.evidence_digest == "digest_b"
    assert room3.get_board(gpt)["review_stage"] == "independent_review"


def test_internal_runner_supports_dynamic_n_observers_including_openai_compatible(tmp_path, monkeypatch):
    from lapo.review.runner import ObserverRunner
    from lapo.review.policy import ReviewPolicy
    from lapo.review.room import ReviewRoom, resolve_review_room_dir
    from lapo.mcp.identities import make_builtin_principal

    orch = tmp_path / "state_n"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini", "observer:deepseek"],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "fake-gpt",
                        "credential_key_id": "key-gpt",
                    },
                    "gemini": {
                        "enabled": True,
                        "provider_type": "gemini",
                        "model": "fake-gemini",
                        "credential_key_id": "key-gemini",
                    },
                    "deepseek": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "deepseek-coder",
                        "credential_key_id": "key-deepseek",
                        "base_url": "https://api.example.invalid/v1",
                    },
                },
                "scheduler": {"debounce_seconds": 0},
            },
            "live_request_policy": {"authority_mode": "user_only"},
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")

    journal = ActivityJournal(orch / "review_journal", project_id="phase6-n-observers")
    journal.record_file_revision(
        "src/app.py",
        operation="write",
        new_content="def run():\n    return 42\n",
        phase_id=1,
        emit_event=True,
    )

    seen_calls = []

    class _FakeProvider:
        def __init__(self, obs_id):
            self.obs_id = obs_id

        def complete_json(self, _sys, user_prompt):
            payload = json.loads(user_prompt)
            seen_calls.append((self.obs_id, payload["stage"]))
            return {"summary": f"{self.obs_id} ok", "findings": []}

    class _FakeBridge:
        def evaluate_and_enqueue(self, **kwargs):
            return {"ok": True, "enqueue_status": "none"}

    phase_manager = SimpleNamespace(
        get_phase_by_id=lambda pid: SimpleNamespace(
            id=pid, name="P1", prompt="Do work", phase_mode="implement", acceptance_criteria=[]
        )
    )
    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=_FakeBridge(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        phase_manager=phase_manager,
        credential_store=object(),
    )
    monkeypatch.setattr(runner, "_provider", lambda obs_id: _FakeProvider(obs_id))

    result = runner._review_phase(1, reason="n_observers_test")
    assert result["ok"] is True
    assert result["status"] == "reviewed"
    assert set(seen_calls) == {
        ("gpt", "independent_review"),
        ("gemini", "independent_review"),
        ("deepseek", "independent_review"),
        ("gpt", "cross_review"),
        ("gemini", "cross_review"),
        ("deepseek", "cross_review"),
    }

    room = ReviewRoom(
        resolve_review_room_dir(orch),
        journal=journal,
        policy=ReviewPolicy.load(orch / "review_policy.json"),
        project_id=journal.project_id,
        run_id=journal.run_id,
        phase_id=1,
    )
    board = room.get_board(make_builtin_principal("admin"))
    assert set(board["completed_independent_observers"]) == {
        "observer:gpt",
        "observer:gemini",
        "observer:deepseek",
    }


def test_review_settings_tab_isolation_and_custom_observer_persistence(tmp_path):
    import ast
    from pathlib import Path

    root_dir = Path(__file__).resolve().parent.parent
    tab_file = root_dir / "lapo" / "ui" / "review_settings_tab.py"
    tree = ast.parse(tab_file.read_text(encoding="utf-8"), filename=str(tab_file))
    forbidden_prefixes = ("lapo.supervision", "lapo.adapters.strata", "mcp")
    for node in ast.walk(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods = [node.module]
        for mod in mods:
            for bad in forbidden_prefixes:
                assert mod != bad and not mod.startswith(bad + ".")

    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
        root.withdraw()
    except tk.TclError:
        pytest.skip("Tk display not available in this environment")

    from lapo.ui.review_settings_tab import ReviewSettingsTab

    orch = tmp_path / "orch_ui"
    orch.mkdir()
    try:
        tab = ReviewSettingsTab(root, orchestrator_dir=orch)
        tab._observers.append({
            "id": "deepseek",
            "required": True,
            "runner_enabled": True,
            "provider_type": "openai_compatible",
            "model": "deepseek-r1",
            "credential_key_id": "vault-deepseek",
            "base_url": "https://api.example.invalid/v1",
        })
        tab.var_runner_enabled.set(True)
        tab.var_authority_mode.set("manual_approval")
        assert tab.validate_and_save(confirm_privacy=False) is True

        saved = json.loads((orch / "review_policy.json").read_text(encoding="utf-8"))
        mar = saved["multi_agent_review"]
        assert "observer:deepseek" in mar["required_independent_observers"]
        assert mar["observer_runner"]["enabled"] is True
        assert mar["observer_runner"]["providers"]["deepseek"]["provider_type"] == "openai_compatible"
        assert mar["live_request_policy"]["authority_mode"] == "manual_approval"
    finally:
        root.destroy()


def test_observer_runner_status_separates_policy_from_runtime_without_starting(tmp_path):
    from lapo.review.runner import ObserverRunner

    policy_path = tmp_path / "review_policy.json"
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "gpt": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "test-gpt",
                        "credential_key_id": "test-gpt-vault-id",
                    },
                    "gemini": {
                        "enabled": True,
                        "provider_type": "gemini",
                        "model": "test-gemini",
                        "credential_key_id": "test-gemini-vault-id",
                    },
                },
            },
        }
    }
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(tmp_path / "review_journal", project_id="runner-status-test")
    runner = ObserverRunner(
        orchestrator_dir=tmp_path,
        journal=journal,
        review_bridge=object(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
    )

    configured = runner.get_status()
    assert configured["ok"] is True
    assert configured["status"] == "configured_not_started"
    assert configured["policy_enabled"] is True
    assert configured["ready"] is True
    assert configured["started"] is False
    assert set(configured["configured_observers"]) == {"observer:gpt", "observer:gemini"}
    assert configured["missing_required_observers"] == []

    policy["multi_agent_review"]["observer_runner"]["providers"].pop("gemini")
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    missing = runner.get_status()
    assert missing["status"] == "missing_required_providers"
    assert missing["ready"] is False
    assert missing["missing_required_observers"] == ["observer:gemini"]

    policy["multi_agent_review"]["observer_runner"]["enabled"] = False
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    disabled = runner.get_status()
    assert disabled["status"] == "disabled_by_policy"
    assert disabled["policy_enabled"] is False
    assert disabled["started"] is False
